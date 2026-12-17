package multiagent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"

	"veritysec/internal/einomcp"
	"veritysec/internal/security"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

const (
	infrastructureFailureConsecutiveLimit = 3
	infrastructureFailureTotalLimit       = 5
	infrastructureFailureTextLimit        = 400
)

// RunStatusInfrastructureUnavailable is emitted when a run is stopped by the
// infrastructure failure circuit breaker.
const RunStatusInfrastructureUnavailable = "infrastructure_unavailable"

var errRunInfrastructureUnavailable = errors.New("tool infrastructure unavailable")

type infrastructureFailureSnapshot struct {
	Consecutive int
	Total       int
	LastTool    string
	LastError   string
}

// runInfrastructureGuard is per-run and shared by every agent in that run. It
// counts distinct tool results that carry security.InfrastructureFailureMarker.
// It trips after three consecutive failures or five total failures, so changing
// tool names or interleaving unrelated tools cannot keep a broken runtime alive
// until max_iterations is exhausted.
type runInfrastructureGuard struct {
	mu          sync.Mutex
	logger      *zap.Logger
	initialized bool
	seen        map[string]struct{}
	consecutive int
	total       int
	lastTool    string
	lastError   string
	tripped     bool
}

func newRunInfrastructureGuard(logger *zap.Logger) *runInfrastructureGuard {
	return &runInfrastructureGuard{
		logger: logger,
		seen:   make(map[string]struct{}),
	}
}

func (g *runInfrastructureGuard) Middleware() adk.TypedChatModelAgentMiddleware[*schema.AgenticMessage] {
	if g == nil {
		return nil
	}
	return &runInfrastructureGuardMiddleware{
		TypedBaseChatModelAgentMiddleware: &adk.TypedBaseChatModelAgentMiddleware[*schema.AgenticMessage]{},
		guard:                             g,
	}
}

type runInfrastructureGuardMiddleware struct {
	*adk.TypedBaseChatModelAgentMiddleware[*schema.AgenticMessage]
	guard *runInfrastructureGuard
}

func (m *runInfrastructureGuardMiddleware) BeforeModelRewriteState(
	ctx context.Context,
	state *adk.TypedChatModelAgentState[*schema.AgenticMessage],
	mc *adk.TypedModelContext[*schema.AgenticMessage],
) (context.Context, *adk.TypedChatModelAgentState[*schema.AgenticMessage], error) {
	_ = mc
	if m == nil || m.guard == nil || state == nil {
		return ctx, state, nil
	}
	m.guard.observe(state.Messages)
	if m.guard.Tripped() {
		snap := m.guard.Snapshot()
		return ctx, state, fmt.Errorf("%w: %d total failures (%d consecutive), last tool %q",
			errRunInfrastructureUnavailable, snap.Total, snap.Consecutive, snap.LastTool)
	}
	return ctx, state, nil
}

func (g *runInfrastructureGuard) observe(messages []*schema.AgenticMessage) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.seen == nil {
		g.seen = make(map[string]struct{})
	}
	for _, msg := range messages {
		if msg == nil {
			continue
		}
		for _, block := range msg.ContentBlocks {
			if block == nil || block.FunctionToolResult == nil {
				continue
			}
			result := block.FunctionToolResult
			identity := infrastructureToolResultIdentity(result)
			if _, seen := g.seen[identity]; seen {
				continue
			}
			g.seen[identity] = struct{}{}
			// Tool results already in history when the run starts are context, not
			// failures produced by this run. Mark them as seen and start counting
			// only with subsequent results.
			if !g.initialized {
				continue
			}
			text := agenticFunctionToolResultText(result)
			if !isInfrastructureFailureText(text) {
				if !strings.HasPrefix(strings.TrimSpace(text), einomcp.ToolErrorPrefix) {
					g.consecutive = 0
				}
				continue
			}
			g.consecutive++
			g.total++
			g.lastTool = strings.TrimSpace(result.Name)
			g.lastError = compactInfrastructureFailureText(text)
			if !g.tripped && (g.consecutive >= infrastructureFailureConsecutiveLimit || g.total >= infrastructureFailureTotalLimit) {
				g.tripped = true
				if g.logger != nil {
					g.logger.Warn("run stopped: tool infrastructure unavailable",
						zap.Int("consecutive_failures", g.consecutive),
						zap.Int("total_failures", g.total),
						zap.String("last_tool", g.lastTool),
						zap.String("last_error", g.lastError),
					)
				}
			}
		}
	}
	g.initialized = true
}

func (g *runInfrastructureGuard) Tripped() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.tripped
}

func (g *runInfrastructureGuard) Snapshot() infrastructureFailureSnapshot {
	if g == nil {
		return infrastructureFailureSnapshot{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return infrastructureFailureSnapshot{
		Consecutive: g.consecutive,
		Total:       g.total,
		LastTool:    g.lastTool,
		LastError:   g.lastError,
	}
}

func infrastructureToolResultIdentity(result *schema.FunctionToolResult) string {
	if result == nil {
		return "nil"
	}
	if callID := strings.TrimSpace(result.CallID); callID != "" {
		return "call:" + callID
	}
	text := agenticFunctionToolResultText(result)
	sum := sha256.Sum256([]byte(strings.TrimSpace(result.Name) + "\x00" + text))
	return fmt.Sprintf("hash:%s:%x", strings.TrimSpace(result.Name), sum[:16])
}

func agenticFunctionToolResultText(result *schema.FunctionToolResult) string {
	if result == nil {
		return ""
	}
	var b strings.Builder
	for _, block := range result.Content {
		if block == nil || block.Text == nil {
			continue
		}
		if text := strings.TrimSpace(block.Text.Text); text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(text)
		}
	}
	return strings.TrimSpace(b.String())
}

func isInfrastructureFailureText(text string) bool {
	text = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(text), einomcp.ToolErrorPrefix))
	return strings.Contains(text, security.InfrastructureFailureMarker)
}

func compactInfrastructureFailureText(text string) string {
	text = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(text), einomcp.ToolErrorPrefix))
	runes := []rune(text)
	if len(runes) > infrastructureFailureTextLimit {
		return string(runes[:infrastructureFailureTextLimit]) + "…"
	}
	return text
}
