package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"veritysec/internal/authctx"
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

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolEnvironmentWork,
		Description:      "Work Memory: the environment's durable objectives and work items. The work belongs to the environment, not this conversation. action=list returns ready and claimed items with IDs. action=claim takes a ready item with a lease for THIS conversation; only the claiming conversation can heartbeat, release, complete, block or cancel it. action=create records a new work item (optionally under an objective, with dependencies). action=complete records a durable result and evidence IDs. If your conversation ends, another conversation can claim the item after the lease expires.",
		ShortDescription: "List, claim and complete environment-owned work",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"action":         map[string]interface{}{"type": "string", "enum": []string{"list", "create", "claim", "heartbeat", "release", "complete", "block", "unblock", "cancel"}, "description": "Default list."},
				"work_item_id":   map[string]interface{}{"type": "string", "description": "Target work item for non-list actions."},
				"objective_id":   map[string]interface{}{"type": "string", "description": "Objective for action=create or list filter."},
				"title":          map[string]interface{}{"type": "string", "description": "Title for action=create."},
				"description":    map[string]interface{}{"type": "string", "description": "Description for action=create."},
				"kind":           map[string]interface{}{"type": "string", "description": "investigation, verification, remediation, reporting or generic."},
				"priority":       map[string]interface{}{"type": "integer", "description": "Higher runs first."},
				"dependencies":   map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Work item IDs that must finish first."},
				"result":         map[string]interface{}{"type": "string", "description": "Outcome for action=complete."},
				"evidence_ids":   map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Evidence produced by action=complete."},
				"reason":         map[string]interface{}{"type": "string", "description": "Reason for block, unblock, release or cancel."},
				"lease_seconds":  map[string]interface{}{"type": "integer", "description": "Claim lease, default 1800 seconds."},
				"ready":          map[string]interface{}{"type": "boolean", "description": "For action=list: only items whose dependencies are done."},
				"include_closed": map[string]interface{}{"type": "boolean", "description": "For action=list: include done and cancelled items."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		env, err := currentEnvironment(db, ctx)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		convID := conversationIDFromToolCtx(ctx)
		action := strings.ToLower(strings.TrimSpace(strArg(args, "action")))
		if action == "" {
			action = "list"
		}
		lease := database.DefaultWorkLease
		if v, ok := args["lease_seconds"].(float64); ok && v > 0 {
			lease = time.Duration(v) * time.Second
		}
		if action == "list" {
			filter := database.WorkItemFilter{
				ObjectiveID:   strings.TrimSpace(strArg(args, "objective_id")),
				Kind:          strings.ToLower(strings.TrimSpace(strArg(args, "kind"))),
				ReadyOnly:     boolArg(args, "ready"),
				IncludeClosed: boolArg(args, "include_closed"),
				Limit:         100,
			}
			items, err := db.ListEnvironmentWorkItems(env.ID, filter, conversationIDUser(ctx), convID)
			if err != nil {
				return textResult("Error: "+err.Error(), true), nil
			}
			return textResult(formatWorkItems(env, items), false), nil
		}
		if action == "create" {
			item, err := db.CreateEnvironmentWorkItem(env.ID, database.CreateWorkItemInput{
				ObjectiveID:  strings.TrimSpace(strArg(args, "objective_id")),
				Title:        strings.TrimSpace(strArg(args, "title")),
				Description:  strArg(args, "description"),
				Kind:         strings.TrimSpace(strArg(args, "kind")),
				Priority:     intArg(args, "priority", 0),
				Dependencies: stringListArg(args, "dependencies"),
			}, conversationIDUser(ctx), convID)
			if err != nil {
				return textResult("Error: "+err.Error(), true), nil
			}
			return textResult(formatWorkItems(env, []*database.EnvironmentWorkItem{item}), false), nil
		}
		workItemID := strings.TrimSpace(strArg(args, "work_item_id"))
		if workItemID == "" {
			return textResult("work_item_id is required for action="+action, true), nil
		}
		actor := conversationIDUser(ctx)
		var item *database.EnvironmentWorkItem
		switch action {
		case "claim":
			item, err = db.ClaimEnvironmentWorkItem(env.ID, workItemID, actor, convID, lease)
		case "heartbeat":
			item, err = db.HeartbeatEnvironmentWorkItem(env.ID, workItemID, actor, convID, lease)
		case "release":
			item, err = db.ReleaseEnvironmentWorkItem(env.ID, workItemID, actor, convID, strArg(args, "reason"))
		case "complete":
			item, err = db.CompleteEnvironmentWorkItem(env.ID, workItemID, actor, convID, strArg(args, "result"), stringListArg(args, "evidence_ids"))
		case "block":
			item, err = db.BlockEnvironmentWorkItem(env.ID, workItemID, actor, convID, strArg(args, "reason"))
		case "unblock":
			item, err = db.UnblockEnvironmentWorkItem(env.ID, workItemID, actor, convID, strArg(args, "reason"))
		case "cancel":
			item, err = db.CancelEnvironmentWorkItem(env.ID, workItemID, actor, convID, strArg(args, "reason"))
		default:
			return textResult("unknown action "+action, true), nil
		}
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		result := formatWorkItems(env, []*database.EnvironmentWorkItem{item})
		if action == "claim" {
			result += "\nOnly this conversation may heartbeat, release or complete the item. Claiming it again from another conversation requires releasing it or waiting for the lease to expire."
		}
		return textResult(result, false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolEnvironmentContext,
		Description:      "Controlled retrieval from the current environment's persistent memory. Returns token-bounded, provenance-tagged items instead of a transcript dump. Choose kinds (work, objective, investigation, evidence, fact, hypothesis, work_event, activity, capability), an optional substring query, and a token budget. Defaults: all kinds, 20 items, 2000 tokens. The read is audited as context.retrieved.",
		ShortDescription: "Retrieve bounded environment context with provenance",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kinds":        map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Kinds to search; defaults to all."},
				"query":        map[string]interface{}{"type": "string", "description": "Optional substring filter."},
				"limit":        map[string]interface{}{"type": "integer", "description": "Max candidates (default 20, max 100)."},
				"token_budget": map[string]interface{}{"type": "integer", "description": "Max estimated tokens (default 2000, max 16000)."},
				"purpose":      map[string]interface{}{"type": "string", "description": "Why the context is needed; recorded in the audit."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		env, err := currentEnvironment(db, ctx)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		opts := database.RetrievalOptions{
			Purpose:     strArg(args, "purpose"),
			Query:       strArg(args, "query"),
			Kinds:       stringListArg(args, "kinds"),
			Limit:       intArg(args, "limit", 0),
			TokenBudget: intArg(args, "token_budget", 0),
		}
		pack, err := db.RetrieveEnvironmentContext(env.ID, opts, conversationIDUser(ctx), conversationIDFromToolCtx(ctx))
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		return textResult(formatContextPack(pack), false), nil
	})
}

func formatWorkItems(env *database.Environment, items []*database.EnvironmentWorkItem) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Work in environment %s (%s):\n", env.Name, env.ID)
	if len(items) == 0 {
		b.WriteString("(no matching work items)\n")
		return strings.TrimSpace(b.String())
	}
	for _, item := range items {
		ready := ""
		if item.Ready {
			ready = ", ready"
		}
		fmt.Fprintf(&b, "- %s | %s | %s | %s | priority %d%s\n", item.ID, item.Title, item.Kind, item.Status, item.Priority, ready)
		if item.ObjectiveID != "" {
			fmt.Fprintf(&b, "  objective %s\n", item.ObjectiveID)
		}
		if item.ClaimedByConversation != "" {
			fmt.Fprintf(&b, "  claimed by chat %s (worker %s) until %s\n", item.ClaimedByConversation, item.ClaimedBy, formatCapabilityTime(derefTime(item.LeaseExpiresAt)))
		}
		if len(item.Dependencies) > 0 {
			fmt.Fprintf(&b, "  depends on %s\n", strings.Join(item.Dependencies, ", "))
		}
		if item.BlockedReason != "" {
			fmt.Fprintf(&b, "  blocked: %s\n", truncateRunes(item.BlockedReason, 160))
		}
		if item.ResultSummary != "" {
			fmt.Fprintf(&b, "  result: %s\n", truncateRunes(item.ResultSummary, 200))
		}
	}
	return strings.TrimSpace(b.String())
}

func formatContextPack(pack *database.EnvironmentContextPack) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Environment context (%d items, ~%d/%d tokens, %d omitted):\n", len(pack.Items), pack.EstimatedTokens, pack.TokenBudget, pack.Omitted)
	if len(pack.Items) == 0 {
		b.WriteString("(nothing matched within the budget)\n")
		return strings.TrimSpace(b.String())
	}
	for _, item := range pack.Items {
		fmt.Fprintf(&b, "- [%s] %s | %s", item.Kind, item.ID, item.Title)
		if item.Status != "" {
			fmt.Fprintf(&b, " | %s", item.Status)
		}
		fmt.Fprintf(&b, " | provenance %s", item.Provenance)
		if item.ConversationID != "" {
			fmt.Fprintf(&b, " | chat %s", item.ConversationID)
		}
		b.WriteString("\n")
		if item.Summary != "" {
			fmt.Fprintf(&b, "  %s\n", truncateRunes(item.Summary, 240))
		}
	}
	return strings.TrimSpace(b.String())
}

func derefTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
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

func conversationIDUser(ctx context.Context) string {
	if principal, ok := authctx.PrincipalFromContext(ctx); ok {
		return principal.UserID
	}
	return ""
}

func stringListArg(args map[string]interface{}, key string) []string {
	switch v := args[key].(type) {
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return v
	case string:
		var out []string
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return out
	}
	return nil
}
