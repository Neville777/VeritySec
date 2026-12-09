package toolregistry

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
)

type stubTool struct {
	name string
	desc string
}

func (s stubTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{Name: s.name, Desc: s.desc}, nil
}

func (s stubTool) InvokableRun(context.Context, string, ...tool.Option) (string, error) {
	return "", nil
}

func stubTools(names ...string) []tool.BaseTool {
	out := make([]tool.BaseTool, 0, len(names))
	for _, n := range names {
		out = append(out, stubTool{name: n, desc: "stub " + n})
	}
	return out
}

func TestCategoryForUsesExplicitMetadata(t *testing.T) {
	cases := map[string]string{
		"nmap":        CategoryRecon,
		"ffuf":        CategoryWeb,
		"metasploit":  CategoryNetwork,
		"prowler":     CategoryCloud,
		"volatility3": CategoryForensic,
		"checksec":    CategoryCTF,
		"search_cves": CategoryIntel,
		"read_file":   CategoryFilesystem,
		"skill":       CategorySkill,
	}
	for name, want := range cases {
		if got := CategoryFor(name, ""); got != want {
			t.Fatalf("CategoryFor(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestDescribeCategoriesIsCompact(t *testing.T) {
	desc := DescribeCategories([]string{"nmap", "masscan", "ffuf", "nikto"})
	if strings.Contains(desc, "ffuf,") && strings.Contains(desc, "nmap,") && len(desc) > 200 {
		t.Fatalf("catalog should stay compact, got %q", desc)
	}
	if !strings.Contains(desc, CategoryRecon) || !strings.Contains(desc, CategoryWeb) {
		t.Fatalf("catalog missing categories: %q", desc)
	}
}

func TestSearchCategoryLoadsOnlyMatchingTools(t *testing.T) {
	mw := newTestMiddleware(t, 4, stubTools("nmap", "ffuf", "masscan", "nikto", "prowler"))
	res, err := mw.search("category:recon", nil)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(res.Matches) != 2 || res.Matches[0] != "nmap" || res.Matches[1] != "masscan" {
		t.Fatalf("matches = %v", res.Matches)
	}
}

func TestSearchCatalogAndSelect(t *testing.T) {
	mw := newTestMiddleware(t, 4, stubTools("nmap", "ffuf"))
	res, err := mw.search("catalog", nil)
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	if len(res.Categories) == 0 {
		t.Fatal("catalog returned no categories")
	}
	res, err = mw.search("select:ffuf,nope", nil)
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	if len(res.Matches) != 1 || res.Matches[0] != "ffuf" {
		t.Fatalf("select matches = %v", res.Matches)
	}
}

func TestDynamicLoadCapEvictsOldestSelection(t *testing.T) {
	mw := newTestMiddleware(t, 2, stubTools("nmap", "ffuf", "masscan", "nikto"))
	state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{
		Messages: []*schema.AgenticMessage{
			toolSearchResultMsg(`{"matches":["nmap"]}`),
			toolSearchResultMsg(`{"matches":["ffuf"]}`),
			toolSearchResultMsg(`{"matches":["masscan"]}`),
		},
	}
	_, out, err := mw.BeforeModelRewriteState(context.Background(), state, nil)
	if err != nil {
		t.Fatalf("BeforeModelRewriteState: %v", err)
	}
	names := dynamicNames(out.ToolInfos)
	if len(names) != 2 {
		t.Fatalf("active = %v, want 2", names)
	}
	if names[0] != "ffuf" || names[1] != "masscan" {
		t.Fatalf("active = %v, want newest two", names)
	}
}

func TestActiveSetRestoredFromStateDir(t *testing.T) {
	dir := t.TempDir()
	tools := stubTools("nmap", "ffuf")
	cfg := &Config{DynamicTools: tools, MaxLoaded: 2, StateDir: dir}
	mw1, err := NewTyped[*schema.AgenticMessage](context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewTyped: %v", err)
	}
	state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{
		Messages: []*schema.AgenticMessage{toolSearchResultMsg(`{"matches":["nmap","ffuf"]}`)},
	}
	if _, _, err := mw1.BeforeModelRewriteState(context.Background(), state, nil); err != nil {
		t.Fatalf("first call: %v", err)
	}

	mw2, err := NewTyped[*schema.AgenticMessage](context.Background(), cfg)
	if err != nil {
		t.Fatalf("second NewTyped: %v", err)
	}
	resumed := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{}
	_, out, err := mw2.BeforeModelRewriteState(context.Background(), resumed, nil)
	if err != nil {
		t.Fatalf("resume call: %v", err)
	}
	names := dynamicNames(out.ToolInfos)
	if len(names) != 2 || names[0] != "nmap" || names[1] != "ffuf" {
		t.Fatalf("restored active = %v", names)
	}
}

func TestActiveSetSurvivesCompaction(t *testing.T) {
	mw := newTestMiddleware(t, 4, stubTools("nmap", "ffuf"))
	first := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{
		Messages: []*schema.AgenticMessage{toolSearchResultMsg(`{"matches":["nmap","ffuf"]}`)},
	}
	if _, _, err := mw.BeforeModelRewriteState(context.Background(), first, nil); err != nil {
		t.Fatalf("first call: %v", err)
	}
	// Compaction replaces the tool_search result with a summary and drops the original JSON.
	compacted := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{
		Messages: []*schema.AgenticMessage{{
			Role: schema.AgenticRoleTypeSystem,
			ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.UserInputText{
				Text: "[summary] earlier tool_search results were compacted",
			})},
		}},
	}
	_, out, err := mw.BeforeModelRewriteState(context.Background(), compacted, nil)
	if err != nil {
		t.Fatalf("compacted call: %v", err)
	}
	names := dynamicNames(out.ToolInfos)
	if len(names) != 2 || names[0] != "nmap" || names[1] != "ffuf" {
		t.Fatalf("active after compaction = %v", names)
	}
}

func newTestMiddleware(t *testing.T, maxLoaded int, tools []tool.BaseTool) *typedMiddleware[*schema.AgenticMessage] {
	t.Helper()
	mw, err := NewTyped[*schema.AgenticMessage](context.Background(), &Config{
		DynamicTools: tools,
		MaxLoaded:    maxLoaded,
		MaxResults:   8,
	})
	if err != nil {
		t.Fatalf("NewTyped: %v", err)
	}
	typed, ok := mw.(*typedMiddleware[*schema.AgenticMessage])
	if !ok {
		t.Fatalf("unexpected middleware type %T", mw)
	}
	return typed
}

func toolSearchResultMsg(payload string) *schema.AgenticMessage {
	return &schema.AgenticMessage{
		Role: schema.AgenticRoleTypeUser,
		ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.FunctionToolResult{
			CallID: "call-1",
			Name:   toolSearchToolName,
			Content: []*schema.FunctionToolResultContentBlock{{
				Type: schema.FunctionToolResultContentBlockTypeText,
				Text: &schema.UserInputText{Text: payload},
			}},
		})},
	}
}

func dynamicNames(infos []*schema.ToolInfo) []string {
	var names []string
	for _, info := range infos {
		if info != nil && info.Extra[dynamicMarkerKey] == true {
			names = append(names, info.Name)
		}
	}
	return names
}

func TestSearchResultJSONHasMatches(t *testing.T) {
	mw := newTestMiddleware(t, 4, stubTools("nmap"))
	out, err := mw.runSearch(`{"query":"select:nmap"}`)
	if err != nil {
		t.Fatalf("runSearch: %v", err)
	}
	var res searchResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(res.Matches) != 1 || res.Matches[0] != "nmap" {
		t.Fatalf("result = %s", out)
	}
}

func TestEvictionDoesNotUnregisterTools(t *testing.T) {
	mw := newTestMiddleware(t, 1, stubTools("nmap", "ffuf", "get_tool_execution"))
	_, runCtx, err := mw.BeforeAgent(context.Background(), &adk.ChatModelAgentContext{})
	if err != nil {
		t.Fatalf("BeforeAgent: %v", err)
	}
	if len(runCtx.Tools) != 4 { // 3 dynamic + tool_search
		t.Fatalf("registered tools = %d, want 4", len(runCtx.Tools))
	}
	state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{
		Messages: []*schema.AgenticMessage{toolSearchResultMsg(`{"matches":["nmap","ffuf"]}`)},
	}
	_, out, err := mw.BeforeModelRewriteState(context.Background(), state, nil)
	if err != nil {
		t.Fatalf("BeforeModelRewriteState: %v", err)
	}
	if got := dynamicNames(out.ToolInfos); len(got) != 1 || got[0] != "ffuf" {
		t.Fatalf("active schemas = %v, want ffuf only", got)
	}
	// Eviction changes the prompt schemas only: every tool stays registered so a running or
	// previously started execution remains addressable by execution_id.
	if len(runCtx.Tools) != 4 {
		t.Fatalf("eviction unregistered tools: %d", len(runCtx.Tools))
	}
}
