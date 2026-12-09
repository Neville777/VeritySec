package toolregistry

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

const (
	toolSearchToolName = "tool_search"
	defaultMaxLoaded   = 12
	defaultMaxResults  = 8
	hardMaxResults     = 10
	reminderExtraKey   = "__toolregistry_reminder__"
	dynamicMarkerKey   = "toolregistry_dynamic"
	stateFileName      = "active.json"
	maxEvictedNotices  = 8
)

// Config controls the deferred tool registry. Every tool in DynamicTools stays registered and
// callable; only the definitions of the most recently selected MaxLoaded tools are sent to the
// model. Older selections are evicted from the prompt and can be reselected with tool_search.
type Config struct {
	DynamicTools []tool.BaseTool
	// MaxLoaded bounds dynamically active tool schemas (default 12).
	MaxLoaded int
	// MaxResults bounds one discovery result (default 8, hard cap 10).
	MaxResults int
	// StateDir persists the active set so compaction or a resumed session does not lose tools.
	StateDir string
	Logger   *zap.Logger
}

// NewTyped constructs the bounded, category-aware tool registry middleware.
func NewTyped[M adk.MessageType](ctx context.Context, cfg *Config) (adk.TypedChatModelAgentMiddleware[M], error) {
	if cfg == nil {
		return nil, fmt.Errorf("tool registry: config is required")
	}
	if len(cfg.DynamicTools) == 0 {
		return nil, fmt.Errorf("tool registry: dynamic tools are required")
	}
	maxLoaded := cfg.MaxLoaded
	if maxLoaded <= 0 {
		maxLoaded = defaultMaxLoaded
	}
	maxResults := cfg.MaxResults
	if maxResults <= 0 {
		maxResults = defaultMaxResults
	}
	if maxResults > hardMaxResults {
		maxResults = hardMaxResults
	}

	byName := make(map[string]*schema.ToolInfo, len(cfg.DynamicTools))
	categoryOf := make(map[string]string, len(cfg.DynamicTools))
	names := make([]string, 0, len(cfg.DynamicTools))
	for _, t := range cfg.DynamicTools {
		if t == nil {
			continue
		}
		info, err := t.Info(ctx)
		if err != nil {
			return nil, fmt.Errorf("tool registry: tool info: %w", err)
		}
		if info == nil || strings.TrimSpace(info.Name) == "" {
			continue
		}
		if _, dup := byName[info.Name]; dup {
			return nil, fmt.Errorf("tool registry: duplicate dynamic tool %q", info.Name)
		}
		byName[info.Name] = info
		categoryOf[info.Name] = CategoryFor(info.Name, info.Desc)
		names = append(names, info.Name)
	}

	m := &typedMiddleware[M]{
		dynamicTools: cfg.DynamicTools,
		byName:       byName,
		categoryOf:   categoryOf,
		names:        names,
		maxLoaded:    maxLoaded,
		maxResults:   maxResults,
		logger:       cfg.Logger,
		reminder:     buildReminder(mustDescribeCategories(cfg.DynamicTools, ctx)),
		statePath:    statePath(cfg.StateDir),
		seed:         loadActiveSet(statePath(cfg.StateDir)),
	}
	if m.logger != nil {
		m.logger.Info("eino middleware: bounded tool registry enabled",
			zap.Int("dynamic_tools", len(m.byName)),
			zap.Int("max_loaded", maxLoaded),
			zap.Int("max_results", maxResults),
			zap.Int("restored_active", len(m.seed)))
	}
	return m, nil
}

// New constructs the non-agentic variant.
func New(ctx context.Context, cfg *Config) (adk.ChatModelAgentMiddleware, error) {
	return NewTyped[*schema.Message](ctx, cfg)
}

type typedMiddleware[M adk.MessageType] struct {
	*adk.TypedBaseChatModelAgentMiddleware[M]
	dynamicTools []tool.BaseTool
	byName       map[string]*schema.ToolInfo
	categoryOf   map[string]string
	names        []string
	maxLoaded    int
	maxResults   int
	logger       *zap.Logger
	reminder     string
	statePath    string
	seed         []string

	mu          sync.Mutex
	active      []string
	lastEvicted []string
}

func (m *typedMiddleware[M]) BeforeAgent(ctx context.Context, runCtx *adk.ChatModelAgentContext) (context.Context, *adk.ChatModelAgentContext, error) {
	if runCtx == nil {
		return ctx, runCtx, nil
	}
	nRunCtx := *runCtx
	nRunCtx.Tools = make([]tool.BaseTool, len(runCtx.Tools), len(runCtx.Tools)+1+len(m.dynamicTools))
	copy(nRunCtx.Tools, runCtx.Tools)
	nRunCtx.Tools = append(nRunCtx.Tools, &registrySearchTool[M]{m: m})
	nRunCtx.Tools = append(nRunCtx.Tools, m.dynamicTools...)
	return ctx, &nRunCtx, nil
}

func (m *typedMiddleware[M]) BeforeModelRewriteState(ctx context.Context, state *adk.TypedChatModelAgentState[M], _ *adk.TypedModelContext[M]) (context.Context, *adk.TypedChatModelAgentState[M], error) {
	if state == nil {
		return ctx, state, nil
	}
	state.Messages = m.ensureReminder(state.Messages)

	selected := m.collectSelections(state.Messages)
	lastUsed := m.collectLastUsed(state.Messages)

	active, evicted := m.boundActive(selected, lastUsed)

	m.mu.Lock()
	m.active = append([]string(nil), active...)
	m.lastEvicted = evicted
	m.mu.Unlock()

	// Rebuild the dynamic portion on every call so eviction is deterministic and compaction
	// cannot leave stale schemas behind.
	kept := state.ToolInfos[:0]
	for _, info := range state.ToolInfos {
		if info == nil {
			continue
		}
		if _, dynamic := m.byName[info.Name]; dynamic {
			continue
		}
		kept = append(kept, info)
	}
	state.ToolInfos = kept
	for _, name := range active {
		if info := m.infoCopy(name); info != nil {
			state.ToolInfos = append(state.ToolInfos, info)
		}
	}

	m.persist(active)
	if m.logger != nil && (len(evicted) > 0 || len(active) > 0) {
		m.logger.Info("eino tool registry state",
			zap.Int("active_dynamic_tools", len(active)),
			zap.Int("evicted_dynamic_tools", len(evicted)),
			zap.Int("max_loaded", m.maxLoaded))
	}
	return ctx, state, nil
}

func (m *typedMiddleware[M]) infoCopy(name string) *schema.ToolInfo {
	src, ok := m.byName[name]
	if !ok || src == nil {
		return nil
	}
	cp := *src
	extra := make(map[string]any, len(cp.Extra)+1)
	for k, v := range cp.Extra {
		extra[k] = v
	}
	extra[dynamicMarkerKey] = true
	cp.Extra = extra
	return &cp
}

// boundActive applies the dynamic-schema budget. Recency is based on tool searches and tool calls;
// output order stays stable (first selection order) to preserve prompt caching.
func (m *typedMiddleware[M]) boundActive(selected []string, lastUsed map[string]int) (active, evicted []string) {
	if len(selected) <= m.maxLoaded {
		return selected, nil
	}
	type entry struct {
		name  string
		order int
		used  int
	}
	entries := make([]entry, 0, len(selected))
	for i, name := range selected {
		entries = append(entries, entry{name: name, order: i, used: lastUsed[name]})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].used != entries[j].used {
			return entries[i].used > entries[j].used
		}
		return entries[i].order > entries[j].order
	})
	keep := make(map[string]bool, m.maxLoaded)
	for i := 0; i < m.maxLoaded && i < len(entries); i++ {
		keep[entries[i].name] = true
	}
	for _, name := range selected {
		if keep[name] {
			active = append(active, name)
		} else {
			evicted = append(evicted, name)
		}
	}
	return active, evicted
}

func (m *typedMiddleware[M]) collectSelections(msgs []M) []string {
	m.mu.Lock()
	current := append([]string(nil), m.active...)
	m.mu.Unlock()
	seen := make(map[string]bool, len(current)+len(m.seed)+len(m.names))
	out := make([]string, 0, len(current)+len(m.seed)+8)
	add := func(name string) {
		if _, ok := m.byName[name]; !ok || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	for _, name := range current {
		add(name)
	}
	for _, name := range m.seed {
		add(name)
	}
	for _, msg := range msgs {
		content, ok := extractToolSearchResult(msg, toolSearchToolName)
		if !ok {
			continue
		}
		var res searchResult
		if err := json.Unmarshal([]byte(content), &res); err != nil {
			continue
		}
		for _, name := range res.Matches {
			add(name)
		}
	}
	return out
}

func (m *typedMiddleware[M]) collectLastUsed(msgs []M) map[string]int {
	used := make(map[string]int, len(m.byName))
	pos := 0
	for _, msg := range msgs {
		pos++
		blocks := contentBlocks(msg)
		for _, b := range blocks {
			if b == nil {
				continue
			}
			switch {
			case b.FunctionToolCall != nil:
				if b.FunctionToolCall.Name != "" {
					used[b.FunctionToolCall.Name] = pos
				}
			case b.FunctionToolResult != nil && b.FunctionToolResult.Name == toolSearchToolName:
				pos++
				var res searchResult
				if text := functionResultText(b.FunctionToolResult); text != "" && json.Unmarshal([]byte(text), &res) == nil {
					for _, name := range res.Matches {
						used[name] = pos
					}
				}
			}
		}
	}
	return used
}

func (m *typedMiddleware[M]) ensureReminder(msgs []M) []M {
	for _, msg := range msgs {
		if hasReminderExtra(msg) {
			return msgs
		}
	}
	reminder := makeReminderMsg[M](m.reminder)
	out := make([]M, 0, len(msgs)+1)
	inserted := false
	for _, msg := range msgs {
		if !inserted && !isSystemRole(msg) {
			out = append(out, reminder)
			inserted = true
		}
		out = append(out, msg)
	}
	if !inserted {
		out = append(out, reminder)
	}
	return out
}

func (m *typedMiddleware[M]) persist(active []string) {
	if m.statePath == "" {
		return
	}
	b, err := json.Marshal(registryState{Active: active})
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(m.statePath), 0o755); err != nil {
		return
	}
	tmp := m.statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, m.statePath)
}

type registryState struct {
	Active []string `json:"active"`
}

func statePath(dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, stateFileName)
}

func loadActiveSet(path string) []string {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var st registryState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil
	}
	return st.Active
}

type registrySearchTool[M adk.MessageType] struct {
	m *typedMiddleware[M]
}

func (t *registrySearchTool[M]) Info(context.Context) (*schema.ToolInfo, error) {
	return searchToolInfo(), nil
}

func (t *registrySearchTool[M]) InvokableRun(_ context.Context, argumentsInJSON string, _ ...tool.Option) (string, error) {
	return t.m.runSearch(argumentsInJSON)
}

func (m *typedMiddleware[M]) runSearch(argumentsInJSON string) (string, error) {
	var args searchArgs
	if err := json.Unmarshal([]byte(argumentsInJSON), &args); err != nil {
		return "", fmt.Errorf("tool_search: invalid arguments: %w", err)
	}
	res, err := m.search(args.Query, args.MaxResults)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	if len(m.lastEvicted) > 0 {
		res.Evicted = append([]string(nil), m.lastEvicted...)
		m.lastEvicted = nil
	}
	m.mu.Unlock()
	b, err := json.Marshal(res)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

type searchArgs struct {
	Query      string `json:"query"`
	MaxResults *int   `json:"max_results,omitempty"`
}

type searchResult struct {
	Matches    []string          `json:"matches"`
	Evicted    []string          `json:"evicted,omitempty"`
	Categories []CategorySummary `json:"categories,omitempty"`
	Hint       string            `json:"hint,omitempty"`
}

func (m *typedMiddleware[M]) search(query string, maxResultsArg *int) (searchResult, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return searchResult{}, fmt.Errorf("tool_search: query is required")
	}
	limit := m.maxResults
	if maxResultsArg != nil && *maxResultsArg > 0 {
		limit = min(*maxResultsArg, hardMaxResults)
	}

	lower := strings.ToLower(query)
	if lower == "catalog" || lower == "categories" || lower == "category" {
		return searchResult{
			Matches:    []string{},
			Categories: SummarizeCategories(m.names),
			Hint:       "Use category:<name> <keywords> or select:<tool1,tool2> to load tool schemas.",
		}, nil
	}

	if strings.HasPrefix(lower, "select:") {
		names := strings.Split(query[len("select:"):], ",")
		matches := make([]string, 0, len(names))
		for _, name := range names {
			name = strings.TrimSpace(name)
			if _, ok := m.byName[name]; ok {
				matches = append(matches, name)
			}
		}
		if len(matches) > limit {
			matches = matches[:limit]
		}
		return searchResult{Matches: matches}, nil
	}

	category := ""
	keywords := lower
	for _, prefix := range []string{"category:", "cat:"} {
		if strings.HasPrefix(lower, prefix) {
			rest := strings.TrimSpace(query[len(prefix):])
			parts := strings.Fields(rest)
			if len(parts) > 0 {
				category = NormalizeCategory(parts[0])
				keywords = strings.ToLower(strings.Join(parts[1:], " "))
			}
			break
		}
	}

	matches := m.rank(category, keywords, limit)
	return searchResult{Matches: matches}, nil
}

func (m *typedMiddleware[M]) rank(category, keywords string, limit int) []string {
	required, tokens := parseKeywords(keywords)
	type scored struct {
		name  string
		score int
		pref  int
	}
	var out []scored
	for _, name := range m.names {
		cat := m.categoryOf[name]
		if category != "" && cat != category {
			continue
		}
		score := 0
		if len(tokens) == 0 && len(required) == 0 {
			// Category browsing: deterministic curated order.
			out = append(out, scored{name: name, score: 0, pref: preferredRank(cat, name)})
			continue
		}
		info := m.byName[name]
		desc := ""
		if info != nil {
			desc = strings.ToLower(info.Desc)
		}
		nameLower := strings.ToLower(name)
		missing := false
		for _, r := range required {
			if !strings.Contains(nameLower, r) {
				missing = true
				break
			}
		}
		if missing {
			continue
		}
		for _, tok := range tokens {
			if strings.Contains(nameLower, tok) {
				score += 6
			}
			if strings.Contains(desc, tok) {
				score += 2
			}
			if strings.Contains(cat, tok) {
				score += 4
			}
		}
		if score == 0 {
			continue
		}
		out = append(out, scored{name: name, score: score, pref: preferredRank(cat, name)})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].score != out[j].score {
			return out[i].score > out[j].score
		}
		if out[i].pref != out[j].pref {
			return out[i].pref < out[j].pref
		}
		return out[i].name < out[j].name
	})
	if len(out) > limit {
		out = out[:limit]
	}
	names := make([]string, 0, len(out))
	for _, s := range out {
		names = append(names, s.name)
	}
	return names
}

func parseKeywords(query string) (required, optional []string) {
	for _, f := range strings.Fields(strings.ToLower(query)) {
		if strings.HasPrefix(f, "+") {
			if len(f) > 1 {
				required = append(required, f[1:])
			}
			continue
		}
		if len(f) >= 2 {
			optional = append(optional, f)
		}
	}
	return required, optional
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func searchToolInfo() *schema.ToolInfo {
	return &schema.ToolInfo{
		Name: toolSearchToolName,
		Desc: "Load deferred tools before calling them. Query modes: " +
			"\"catalog\" lists tool categories and counts; " +
			"\"category:<name> <keywords>\" finds tools in a category; " +
			"keywords search names/descriptions; " +
			"\"select:<tool1,tool2>\" loads exact names. " +
			"Returned tools are callable immediately. At most " + strconv.Itoa(defaultMaxLoaded) +
			" tools stay loaded; older tools are evicted and can be reselected.",
		ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{
			"query": {
				Type:     schema.String,
				Desc:     "Query, e.g. \"category:web http\", \"select:nmap,ffuf\" or \"catalog\".",
				Required: true,
			},
			"max_results": {
				Type:     schema.Integer,
				Desc:     "Maximum tools to load (default 8, max 10).",
				Required: false,
			},
		}),
	}
}

func buildReminder(catalog string) string {
	return "<available-deferred-tools>\n" +
		"Categories: " + catalog + "\n" +
		"Use tool_search with \"catalog\", \"category:<name> <keywords>\", keywords, or \"select:<tool1,tool2>\".\n" +
		"Up to 8 tools per search; at most 12 stay loaded; older tools are evicted and can be reselected.\n" +
		"</available-deferred-tools>"
}

func mustDescribeCategories(tools []tool.BaseTool, ctx context.Context) string {
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		if t == nil {
			continue
		}
		if info, err := t.Info(ctx); err == nil && info != nil && info.Name != "" {
			names = append(names, info.Name)
		}
	}
	return DescribeCategories(names)
}

func makeReminderMsg[M adk.MessageType](content string) M {
	var zero M
	switch any(zero).(type) {
	case *schema.Message:
		msg := schema.UserMessage(content)
		msg.Extra = map[string]any{reminderExtraKey: true}
		return any(msg).(M)
	case *schema.AgenticMessage:
		msg := schema.UserAgenticMessage(content)
		msg.Extra = map[string]any{reminderExtraKey: true}
		return any(msg).(M)
	}
	panic("unreachable")
}

func hasReminderExtra[M adk.MessageType](msg M) bool {
	switch v := any(msg).(type) {
	case *schema.Message:
		if v != nil && v.Extra != nil {
			b, _ := v.Extra[reminderExtraKey].(bool)
			return b
		}
	case *schema.AgenticMessage:
		if v != nil && v.Extra != nil {
			b, _ := v.Extra[reminderExtraKey].(bool)
			return b
		}
	}
	return false
}

func isSystemRole[M adk.MessageType](msg M) bool {
	switch v := any(msg).(type) {
	case *schema.Message:
		return v != nil && v.Role == schema.System
	case *schema.AgenticMessage:
		return v != nil && v.Role == schema.AgenticRoleTypeSystem
	}
	return false
}

func contentBlocks[M adk.MessageType](msg M) []*schema.ContentBlock {
	if v, ok := any(msg).(*schema.AgenticMessage); ok && v != nil {
		return v.ContentBlocks
	}
	return nil
}

func functionResultText(res *schema.FunctionToolResult) string {
	if res == nil {
		return ""
	}
	var sb strings.Builder
	for _, b := range res.Content {
		if b != nil && b.Text != nil {
			sb.WriteString(b.Text.Text)
		}
	}
	return sb.String()
}

func extractToolSearchResult[M adk.MessageType](msg M, toolName string) (string, bool) {
	switch v := any(msg).(type) {
	case *schema.Message:
		if v != nil && v.Role == schema.Tool && v.ToolName == toolName {
			return v.Content, true
		}
	case *schema.AgenticMessage:
		if v == nil {
			return "", false
		}
		for _, block := range v.ContentBlocks {
			if block != nil && block.FunctionToolResult != nil && block.FunctionToolResult.Name == toolName {
				return functionResultText(block.FunctionToolResult), true
			}
		}
	}
	return "", false
}
