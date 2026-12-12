package delegation

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"
)

// ToolDefinition is the delegate_task tool as data.
func ToolDefinition() mcp.Tool {
	return mcp.Tool{
		Name: builtin.ToolDelegateTask,
		Description: "Ask ANOTHER AI participant of this conversation for one targeted contribution on a specific problem " +
			"(for example: analyse this authentication response). This is only a PROPOSAL: the server decides whether the delegation " +
			"is permitted, may ask the user to approve it (a delegate on another provider receives the referenced evidence), and runs " +
			"the delegate with read-only tools and only the context you reference: it does not see the conversation and cannot touch targets. " +
			"The answer is an UNVERIFIED claim: verify it against stored evidence before relying on it. If the delegate refuses or the " +
			"delegation is denied, you get the reason; it is not retried elsewhere. Do not call it for work you can do yourself.",
		ShortDescription: "Propose asking another AI participant for a targeted contribution (server decides)",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"target":    map[string]interface{}{"type": "string", "description": "Channel id or participant id of the AI participant to ask."},
				"objective": map[string]interface{}{"type": "string", "description": "The specific question or analysis wanted (at most 2000 characters)."},
				"evidence_refs": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"},
					"description": "Tool execution, evidence or artifact ids of THIS environment the delegate needs (at most 20). Only these are projected to it."},
				"expected_output": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"},
					"description": "Optional shape of the answer, e.g. [\"analysis\",\"supporting_evidence\",\"alternatives\",\"confidence\"]."},
				"reason": map[string]interface{}{"type": "string", "description": "Optional: why another participant should do this."},
			},
			"required": []string{"target", "objective"},
		},
	}
}

func stringList(v interface{}) []string {
	switch t := v.(type) {
	case []interface{}:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	case string:
		if strings.TrimSpace(t) != "" {
			return []string{t}
		}
	}
	return nil
}

// ParseArgs reads the tool arguments.
func ParseArgs(args map[string]interface{}) Args {
	str := func(k string) string { s, _ := args[k].(string); return s }
	a := Args{Target: str("target"), Objective: str("objective"), Reason: str("reason"),
		EvidenceRefs: stringList(args["evidence_refs"]), ExpectedOutput: stringList(args["expected_output"])}
	// Budgets, permissions and limits come from server policy only: anything else the model sends is ignored.
	for k := range args {
		switch k {
		case "target", "objective", "reason", "evidence_refs", "expected_output":
		default:
			a.Ignored = append(a.Ignored, k)
		}
	}
	sort.Strings(a.Ignored)
	return a
}

// NewToolHandler returns the mcp handler. A denial or failure is a tool result flagged as an error and carrying a
// code, never a transport error, so the model can report it honestly.
func NewToolHandler(s *Service) mcp.ToolHandler {
	return func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if s == nil {
			return result(map[string]interface{}{"status": "denied", "code": CodeNotPermitted, "message": "delegation is not available"}, true), nil
		}
		o := s.Delegate(ctx, ParseArgs(args))
		return result(o.ToolPayload(), o.Status != "completed"), nil
	}
}

// RegisterOn registers delegate_task on the (main) MCP server. Which roles see it is decided by role allowlists and
// the runner's per-turn filter, not here.
func RegisterOn(server *mcp.Server, s *Service) {
	if server == nil {
		return
	}
	server.RegisterTool(ToolDefinition(), NewToolHandler(s))
}

func result(v interface{}, isErr bool) *mcp.ToolResult {
	b, _ := json.MarshalIndent(v, "", "  ")
	return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: string(b)}}, IsError: isErr}
}
