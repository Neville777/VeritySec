package multiagent

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"veritysec/internal/agent"
	"veritysec/internal/config"
	"veritysec/internal/escalation"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"

	"github.com/cloudwego/eino/compose"
	"go.uber.org/zap"
)

// ErrEscalated is returned by RunEinoSingleChatModelAgent when a light-phase turn proposed
// start_investigation and the server escalator ALLOWED it (the conversation is now persisted
// as phase "investigation"). The caller must re-run the same user message with the
// investigation role and the full tool set, at most once per user message. Nothing from the
// aborted light run is returned or saved to the model-facing history.
var ErrEscalated = errors.New("light turn escalated to investigation")

// LightTurn marks a run as a light-phase turn. In such a run the model sees NO MCP tools at all
// except start_investigation (no tool_search catalog, no framework file/shell tools, no
// plan tasks). The tool is registered on a dedicated per-turn MCP server, never on the main
// server, so it can not leak into any full-agent tool list.
type LightTurn struct {
	Escalator *escalation.Escalator
	// Channel is the AI channel id of this run ("" = default channel); the escalator uses it to
	// pick investigation_role.
	Channel string
}

type lightTurnKey struct{}

// WithLightTurn marks ctx as a light-phase turn. A LightTurn without an Escalator is
// still light (the tool then reports "unauthorized" on every call).
func WithLightTurn(ctx context.Context, lt LightTurn) context.Context {
	return context.WithValue(ctx, lightTurnKey{}, &lt)
}

// LightTurnFromContext returns the light-turn marker, if any.
func LightTurnFromContext(ctx context.Context) (*LightTurn, bool) {
	if ctx == nil {
		return nil, false
	}
	lt, ok := ctx.Value(lightTurnKey{}).(*LightTurn)
	return lt, ok && lt != nil
}

// lightToolAgent builds the per-turn agent whose ONLY tool is start_investigation.
func lightToolAgent(appCfg *config.Config, lt *LightTurn, conversationID string, logger *zap.Logger, maxIter int) *agent.Agent {
	if logger == nil {
		logger = zap.NewNop()
	}
	srv := mcp.NewServer(logger)
	// Execution-time policy of the dedicated server: the one registered tool is allowed here (the Escalator performs
	// the real authorization: permissions, conversation/environment access, role, provider); any other name is denied.
	srv.SetToolAuthorizer(func(_ context.Context, toolName string, _ map[string]interface{}) error {
		if toolName != builtin.ToolStartInvestigation {
			return fmt.Errorf("tool %q is not available in the light phase", toolName)
		}
		return nil
	})
	escalation.RegisterOn(srv, escalation.ToolDeps{
		Escalator:      lt.Escalator,
		ConversationID: func(context.Context) string { return conversationID },
		Channel:        func(context.Context) string { return lt.Channel },
	})
	return agent.NewAgent(&appCfg.OpenAI, &appCfg.Agent, srv, nil, logger, maxIter)
}

// lightEscalationMiddleware watches start_investigation results. When the server allowed and
// performed the transition it records that fact and cancels the light run so the model never
// produces a confusing final answer; the caller then re-runs the turn.
func lightEscalationMiddleware(escalated *atomic.Bool, cancel context.CancelCauseFunc) compose.ToolMiddleware {
	check := func(name, result string) {
		if name == builtin.ToolStartInvestigation && escalation.ShouldRerun(extractJSONObject(result)) {
			if escalated.CompareAndSwap(false, true) {
				cancel(ErrEscalated)
			}
		}
	}
	return compose.ToolMiddleware{
		Invokable: func(next compose.InvokableToolEndpoint) compose.InvokableToolEndpoint {
			return func(ctx context.Context, in *compose.ToolInput) (*compose.ToolOutput, error) {
				out, err := next(ctx, in)
				if err == nil && out != nil && in != nil {
					check(in.Name, out.Result)
				}
				return out, err
			}
		},
	}
}

// extractJSONObject returns the first {...} span of s so a bridge prefix/suffix around the
// tool's JSON payload does not hide the decision.
func extractJSONObject(s string) string {
	start, end := -1, -1
	for i, r := range s {
		if r == '{' && start < 0 {
			start = i
		}
		if r == '}' {
			end = i
		}
	}
	if start < 0 || end < start {
		return s
	}
	return s[start : end+1]
}
