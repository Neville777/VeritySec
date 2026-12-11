package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"
)

// registerEnvironmentTools exposes the persistent environment as a controlled
// retrieval interface. Any agent working in a conversation can ask what work
// already exists in its environment instead of treating the transcript as memory.
func registerEnvironmentTools(mcpServer *mcp.Server, db *database.DB) {
	if mcpServer == nil || db == nil {
		return
	}

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolEnvironmentActivity,
		Description:      "List durable tool-execution activity recorded in the current environment (newest first), including executions from earlier conversations. Use this to see what previous agents attempted before starting new work. Optionally filter by status (completed, failed, running, blocked, cancelled) or tool name. Returns execution IDs that get_tool_execution and read_evidence accept.",
		ShortDescription: "List durable execution activity in this environment",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"limit":  map[string]interface{}{"type": "integer", "description": "Maximum items to return (default 30, max 100)."},
				"status": map[string]interface{}{"type": "string", "description": "Optional execution status filter."},
				"tool":   map[string]interface{}{"type": "string", "description": "Optional tool name filter (case-insensitive)."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		env, err := currentEnvironment(db, ctx)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		limit := 30
		if v, ok := args["limit"].(float64); ok && v > 0 {
			limit = int(v)
		}
		statusFilter := strings.ToLower(strings.TrimSpace(strArg(args, "status")))
		toolFilter := strings.ToLower(strings.TrimSpace(strArg(args, "tool")))
		items, err := db.ListEnvironmentActivity(env.ID, 200)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Environment %s (%s) durable activity:\n", env.Name, env.ID)
		printed := 0
		counts := map[string]int{}
		for _, item := range items {
			counts[item.Status]++
			if statusFilter != "" && strings.ToLower(item.Status) != statusFilter {
				continue
			}
			if toolFilter != "" && !strings.Contains(strings.ToLower(item.ToolName), toolFilter) {
				continue
			}
			if printed >= limit {
				continue
			}
			start := item.StartTime
			if start.IsZero() {
				start = time.Time{}
			}
			fmt.Fprintf(&b, "- %s | %s | %s | exec %s", start.UTC().Format("2006-01-02 15:04"), item.ToolName, item.Status, item.ID)
			if item.ConversationID != "" {
				fmt.Fprintf(&b, " | chat %s", item.ConversationID)
			}
			if item.Error != "" {
				fmt.Fprintf(&b, " | error: %s", truncateRunes(strings.TrimSpace(item.Error), 160))
			}
			b.WriteString("\n")
			printed++
		}
		if printed == 0 {
			b.WriteString("(no matching executions)\n")
		}
		fmt.Fprintf(&b, "statuses across %d executions: %v\n", len(items), counts)
		return textResult(strings.TrimSpace(b.String()), false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolEnvironmentPolicy,
		Description:      "Show the execution policy owned by the current environment: per-run token budget, approval mode, capability allowlist, and disabled/quarantined capabilities. Use this before planning a long run so you stay within the environment's allocation.",
		ShortDescription: "Show the environment's execution policy",
		InputSchema:      map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		env, err := currentEnvironment(db, ctx)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		policy, err := db.GetEnvironmentPolicy(env.ID)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		caps, err := db.ListEnvironmentCapabilities(env.ID, "", 200)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Environment policy for %s (%s):\n", env.Name, env.ID)
		fmt.Fprintf(&b, "- run_token_budget: %d (0 = application default)\n", policy.RunTokenBudget)
		pools := db.EnvironmentBudget(env.ID)
		fmt.Fprintf(&b, "- budget_tokens_total: %d (0 = no shared pool)\n", pools.Total)
		if pools.Total > 0 {
			fmt.Fprintf(&b, "- pool used: %d, reserved: %d, available: %d\n", pools.Used, pools.Reserved, pools.Available())
		}
		fmt.Fprintf(&b, "- max_concurrent_executions: %d (0 = application default)\n", policy.MaxConcurrentExecutions)
		fmt.Fprintf(&b, "- approval_mode: %s\n", policy.ApprovalMode)
		if len(policy.AllowedTools) == 0 {
			b.WriteString("- allowed_tools: (all registered capabilities)\n")
		} else {
			fmt.Fprintf(&b, "- allowed_tools: %s\n", strings.Join(policy.AllowedTools, ", "))
		}
		if len(caps) == 0 {
			b.WriteString("- capability overrides: none\n")
		} else {
			b.WriteString("- capability overrides:\n")
			for _, c := range caps {
				fmt.Fprintf(&b, "  %s: %s (state %s, trust %s)\n", c.ToolName, c.Status, c.State, c.Trust)
			}
		}
		if approvals, aerr := db.ListEnvironmentApprovals(env.ID, database.EnvironmentApprovalPending, 20); aerr == nil && len(approvals) > 0 {
			fmt.Fprintf(&b, "- pending approvals: %d\n", len(approvals))
			for _, a := range approvals {
				fmt.Fprintf(&b, "  %s: %s (chat %s)\n", a.ID, a.ToolName, a.ConversationID)
			}
		}
		b.WriteString("Rules enforced at dispatch: capabilities that are not approved/active are rejected, as are disabled/quarantined/untrusted ones; a non-empty allowlist limits tools; the budget can only lower the application run budget; max_concurrent_executions limits running work; approval_mode=required holds each tool call until a member approves that exact call; the shared pool is reserved atomically and reconciled with actual usage.")
		return textResult(b.String(), false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolEnvironmentCapabilities,
		Description:      "List the capability lifecycle of the current environment: what is discovered, installed, validating, unverified, verified, approved, active, quarantined or revoked, with its provenance (source, implementation, version, manifest hash) and revision. Only approved or active capabilities can execute. With tool set, shows that capability's full revision history. Read-only: transitions are made by a person through the environment governance API.",
		ShortDescription: "List the environment's capability lifecycle",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"tool":    map[string]interface{}{"type": "string", "description": "Optional capability/tool name for detail and history."},
				"state":   map[string]interface{}{"type": "string", "description": "Optional lifecycle state filter."},
				"history": map[string]interface{}{"type": "boolean", "description": "Include revision history (requires tool)."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		env, err := currentEnvironment(db, ctx)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		tool := strings.TrimSpace(strArg(args, "tool"))
		if tool != "" {
			cap, err := db.GetEnvironmentCapability(env.ID, tool)
			if err != nil {
				return textResult("Error: capability "+tool+" is not known in this environment", true), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Capability %s in environment %s:\n", cap.ToolName, env.ID)
			fmt.Fprintf(&b, "- state: %s (revision %d, effective status %s, trust %s)\n", cap.State, cap.Version, cap.Status, cap.Trust)
			fmt.Fprintf(&b, "- source: %s\n- implementation: %s %s\n- manifest hash: %s\n", firstCapabilityText(cap.Source), firstCapabilityText(cap.Implementation), firstCapabilityText(cap.ImplementationVersion), firstCapabilityText(cap.ManifestHash))
			if len(cap.Dependencies) > 0 {
				fmt.Fprintf(&b, "- dependencies: %s\n", strings.Join(cap.Dependencies, ", "))
			}
			if cap.ValidationResult != "" {
				fmt.Fprintf(&b, "- validation: %s by %s at %s (%s)\n", cap.ValidationResult, firstCapabilityText(cap.ValidatedBy), formatCapabilityTime(cap.ValidatedAt), firstCapabilityText(cap.ValidationDetail))
			}
			if cap.ApprovedBy != "" {
				fmt.Fprintf(&b, "- approved by: %s at %s\n", cap.ApprovedBy, formatCapabilityTime(cap.ApprovedAt))
			}
			if cap.Reason != "" {
				fmt.Fprintf(&b, "- reason: %s\n", cap.Reason)
			}
			fmt.Fprintf(&b, "- executable now: %v\n", database.CapabilityStateExecutable(cap.State))
			if history, _ := args["history"].(bool); history {
				rows, herr := db.CapabilityHistory(env.ID, tool, 50)
				if herr != nil {
					return textResult("Error: "+herr.Error(), true), nil
				}
				b.WriteString("History:\n")
				for _, h := range rows {
					fmt.Fprintf(&b, "- r%d %s by %s at %s", h.Revision, h.State, firstCapabilityText(h.Actor), formatCapabilityTime(h.CreatedAt))
					if h.ImplementationVersion != "" {
						fmt.Fprintf(&b, " (impl %s)", h.ImplementationVersion)
					}
					if h.Reason != "" {
						fmt.Fprintf(&b, " — %s", h.Reason)
					}
					b.WriteString("\n")
				}
			}
			return textResult(strings.TrimSpace(b.String()), false), nil
		}
		state := strings.ToLower(strings.TrimSpace(strArg(args, "state")))
		caps, err := db.ListEnvironmentCapabilities(env.ID, state, 200)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Capability lifecycle in environment %s (%s):\n", env.Name, env.ID)
		if len(caps) == 0 {
			b.WriteString("(no capabilities discovered or overridden)\n")
		}
		for _, c := range caps {
			exec := "not executable"
			if database.CapabilityStateExecutable(c.State) {
				exec = "executable"
			}
			fmt.Fprintf(&b, "- %s: %s (r%d, %s)", c.ToolName, c.State, c.Version, exec)
			if c.ImplementationVersion != "" || c.Source != "" {
				fmt.Fprintf(&b, " — %s", strings.TrimSpace(c.Source+" "+c.ImplementationVersion))
			}
			b.WriteString("\n")
		}
		b.WriteString("Execution requires state approved or active. Installing, validating or promoting a capability does not authorize it.")
		return textResult(strings.TrimSpace(b.String()), false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolEnvironmentInvestigations,
		Description:      "List the investigations of the current environment and resume one in this conversation. action=list returns id, case, status and checklist progress. action=resume with investigation_id attaches the case to this conversation (any model can continue it; the original conversation is kept as provenance). action=status shows the active checklist of this conversation.",
		ShortDescription: "List or resume environment investigations",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"action":           map[string]interface{}{"type": "string", "enum": []string{"list", "resume", "status"}, "description": "Default list."},
				"investigation_id": map[string]interface{}{"type": "string", "description": "Investigation ID required for action=resume."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		env, err := currentEnvironment(db, ctx)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		action := strings.ToLower(strings.TrimSpace(strArg(args, "action")))
		if action == "" {
			action = "list"
		}
		convID := conversationIDFromToolCtx(ctx)
		switch action {
		case "status":
			inv, err := db.ActiveInvestigationForConversation(convID)
			if err != nil || inv == nil {
				return textResult("No investigation is active for this conversation. Use action=list to find one in this environment, then action=resume.", true), nil
			}
			return textResult(formatInvestigationChecklist(db, inv.ID), false), nil
		case "resume":
			invID := strings.TrimSpace(strArg(args, "investigation_id"))
			if invID == "" {
				return textResult("investigation_id is required for action=resume", true), nil
			}
			inv, err := db.ResumeInvestigationForConversation(env.ID, invID, convID, "")
			if err != nil {
				return textResult("Error: "+err.Error(), true), nil
			}
			return textResult("Resumed investigation in this conversation.\n\n"+formatInvestigationChecklist(db, inv.ID), false), nil
		default:
			invs, err := db.ListEnvironmentInvestigations(env.ID)
			if err != nil {
				return textResult("Error: "+err.Error(), true), nil
			}
			if len(invs) == 0 {
				return textResult("No investigations recorded in this environment.", false), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Investigations in environment %s:\n", env.ID)
			for _, inv := range invs {
				checks, _ := db.ListInvestigationChecks(inv.ID)
				done := 0
				for _, ch := range checks {
					if ch.Status != database.CheckStatusPending {
						done++
					}
				}
				fmt.Fprintf(&b, "- %s | %s | %s | checks %d/%d | origin chat %s\n", inv.ID, inv.CaseID, inv.Status, done, len(checks), inv.ConversationID)
				if strings.TrimSpace(inv.Title) != "" {
					fmt.Fprintf(&b, "  %s\n", strings.TrimSpace(inv.Title))
				}
			}
			b.WriteString("Resume one with action=resume and its id.")
			return textResult(b.String(), false), nil
		}
	})
}

func currentEnvironment(db *database.DB, ctx context.Context) (*database.Environment, error) {
	convID := conversationIDFromToolCtx(ctx)
	if convID == "" {
		return nil, fmt.Errorf("cannot determine the current conversation")
	}
	env, err := db.ResolveEnvironmentForConversation(convID)
	if err != nil {
		return nil, err
	}
	if env == nil {
		return nil, fmt.Errorf("current conversation is not attached to an environment")
	}
	return env, nil
}

func firstCapabilityText(value string) string {
	if strings.TrimSpace(value) == "" {
		return "—"
	}
	return strings.TrimSpace(value)
}

func formatCapabilityTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04")
}
