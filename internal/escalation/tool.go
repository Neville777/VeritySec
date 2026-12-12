package escalation

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"veritysec/internal/authctx"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"
)

// ToolDefinition is the start_investigation tool as data. It is a light-phase-only tool:
// register it on a dedicated server / tool set for light conversations, NEVER on the main
// MCP server that feeds the full agent.
func ToolDefinition() mcp.Tool {
	return mcp.Tool{
		Name: builtin.ToolStartInvestigation,
		Description: "Propose escalating this light chat to a full investigation agent when the user's request needs real " +
			"security tooling, scanning or multi-step work. This is only a PROPOSAL: the server checks the user's authorization, " +
			"the environment, the permitted agent profile and the model provider, and may refuse. Do not claim the investigation has " +
			"started until the tool result says it was allowed. Do not call it for simple questions you can answer directly.",
		ShortDescription: "Propose starting a full investigation (server decides)",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"reason": map[string]interface{}{
					"type":        "string",
					"description": "Why a full investigation is needed, in one or two sentences.",
				},
				"target_summary": map[string]interface{}{
					"type":        "string",
					"description": "Optional short summary of the target/scope the user mentioned (informational only; grants no authorization).",
				},
			},
			"required": []string{"reason"},
		},
	}
}

// ToolDeps wires the handler to the runner's context.
type ToolDeps struct {
	Escalator *Escalator
	// ConversationID extracts the current conversation id from the tool context
	// (e.g. agent.ConversationIDFromContext).
	ConversationID func(ctx context.Context) string
	// Channel returns the AI channel id of the running turn ("" = default channel).
	Channel func(ctx context.Context) string
	// Principal overrides authctx.PrincipalFromContext (tests / background runs).
	Principal func(ctx context.Context) (authctx.Principal, bool)
}

// ToolResultPayload is the JSON text returned to the model. When Allowed and Changed, the
// runner must stop the light turn and re-run it in the investigation phase (see
// ShouldRerun).
type ToolResultPayload struct {
	Decision
	Message string `json:"message"`
}

// NewToolHandler returns the mcp handler. A refusal is a normal (non-error) tool result
// so the model can tell the user honestly; only malformed calls are errors.
func NewToolHandler(d ToolDeps) mcp.ToolHandler {
	return func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		reason, _ := args["reason"].(string)
		target, _ := args["target_summary"].(string)
		if strings.TrimSpace(reason) == "" {
			return textResult(`{"allowed":false,"reason":"invalid_request","message":"reason is required"}`, true), nil
		}
		var p authctx.Principal
		var ok bool
		if d.Principal != nil {
			p, ok = d.Principal(ctx)
		} else {
			p, ok = authctx.PrincipalFromContext(ctx)
		}
		convID := ""
		if d.ConversationID != nil {
			convID = d.ConversationID(ctx)
		}
		channel := ""
		if d.Channel != nil {
			channel = d.Channel(ctx)
		}
		var dec Decision
		if !ok {
			dec = Decision{Reason: ReasonUnauthorized, Detail: "no authenticated principal in this run"}
		} else {
			dec = d.Escalator.Decide(ctx, Request{ConversationID: convID, Reason: reason, TargetSummary: target,
				Channel: channel, Source: "tool", Principal: p})
		}
		msg := dec.Detail
		switch {
		case dec.Allowed && dec.Changed:
			msg = fmt.Sprintf("Investigation started with role %q. The server will continue this turn with the investigation agent.", dec.Role)
		case dec.Allowed:
			msg = "This conversation is already an investigation."
		case msg == "":
			msg = "The investigation was not started: " + dec.Reason
		default:
			msg = "The investigation was NOT started (" + dec.Reason + "): " + msg
		}
		b, _ := json.Marshal(ToolResultPayload{Decision: dec, Message: msg})
		return textResult(string(b), false), nil
	}
}

// ShouldRerun reports whether a start_investigation tool result text means the phase
// changed in this call, i.e. the runner should end the light turn and re-run it with the
// investigation role/tools.
func ShouldRerun(toolResultText string) bool {
	var p ToolResultPayload
	if json.Unmarshal([]byte(toolResultText), &p) != nil {
		return false
	}
	return p.Allowed && p.Changed
}

// RegisterOn registers the tool on the given server. Pass a server dedicated to the light
// phase; registering on the main server would expose the tool to the full agent.
func RegisterOn(server *mcp.Server, d ToolDeps) {
	if server == nil {
		return
	}
	server.RegisterTool(ToolDefinition(), NewToolHandler(d))
}

func textResult(msg string, isErr bool) *mcp.ToolResult {
	return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: msg}}, IsError: isErr}
}
