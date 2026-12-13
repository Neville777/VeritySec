package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"veritysec/internal/agent"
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
		Description:      "List durable tool-execution activity recorded in the current environment (newest first), including executions from earlier conversations. Use this to see what previous agents attempted before starting new work. Optionally filter by status (completed, failed, running, blocked, cancelled) or tool name. The returned IDs are execution UUIDs accepted by get_tool_execution, read_evidence and record_vulnerability's tool_execution_id.",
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
		Name:             builtin.ToolEnvironmentEgress,
		Description:      "Show the environment's outbound network path: proxy, DNS resolver, bind address, callback host and optional proxychains config. HTTP-aware tools receive HTTP_PROXY/HTTPS_PROXY/ALL_PROXY from this profile automatically; raw-socket tools (nmap, masscan) do not honor proxy environment variables, so run them through proxychains4 -f <proxychains_conf> when a proxy is configured. Verify the actual source IP with an execution such as curl -s https://ifconfig.me and record the result. No profile means tools use the host's ambient network path.",
		ShortDescription: "Show the environment's outbound network path",
		InputSchema:      map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		env, err := currentEnvironment(db, ctx)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		profile, err := db.GetEnvironmentEgress(env.ID)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Egress profile for environment %s (%s):\n", env.Name, env.ID)
		if profile == nil {
			b.WriteString("(none — tools use the host's ambient network path)\n")
			b.WriteString("A profile is set by an environment manager through PUT /api/environments/{id}/egress.")
			return textResult(strings.TrimSpace(b.String()), false), nil
		}
		fmt.Fprintf(&b, "- name: %s (v%d)\n", profile.Name, profile.Version)
		fmt.Fprintf(&b, "- proxy: %s\n", firstCapabilityText(redactProxyURL(profile.ProxyURL)))
		fmt.Fprintf(&b, "- dns resolver: %s\n", firstCapabilityText(profile.DNSResolver))
		fmt.Fprintf(&b, "- bind address: %s\n", firstCapabilityText(profile.BindAddress))
		fmt.Fprintf(&b, "- callback host: %s\n", firstCapabilityText(profile.CallbackHost))
		fmt.Fprintf(&b, "- proxychains config: %s\n", firstCapabilityText(profile.ProxychainsConf))
		fmt.Fprintf(&b, "- expected egress IPs: %s\n", firstCapabilityText(strings.Join(profile.ExpectedIPs, ", ")))
		if profile.Notes != "" {
			fmt.Fprintf(&b, "- notes: %s\n", truncateRunes(profile.Notes, 300))
		}
		b.WriteString("HTTP-aware tools inherit the proxy variables automatically, including inside tool containers. Raw-socket tools need proxychains4 -f <proxychains_conf> and are refused when a proxy is set without one. Every profiled execution pins this exact revision and probes the observed public IP from its own execution boundary. Results are recorded as observed (no expected IP set), matched or mismatched against expected_ips, or verification_failed.")
		verifications, _ := db.ListEgressVerifications(env.ID, "", 5)
		if len(verifications) == 0 {
			b.WriteString("\n\nNo execution has been verified against this profile yet. The next profiled execution records the observed source IP.")
		} else {
			b.WriteString("\n\nRecent observations (routing evidence, not configuration):")
			for index, verification := range verifications {
				if index >= 3 {
					break
				}
				state := verification.Status
				switch state {
				case database.EgressVerificationMatched, database.EgressVerificationObserved, database.EgressVerificationMismatched, database.EgressVerificationFailed:
				default:
					state = "unknown"
				}
				fmt.Fprintf(&b, "\n- %s %s via %s", verification.CreatedAt.UTC().Format(time.RFC3339), state, firstCapabilityText(verification.Method))
				if verification.ObservedIP != "" {
					fmt.Fprintf(&b, " observed_ip=%s", verification.ObservedIP)
				}
				fmt.Fprintf(&b, " (execution %s, profile v%d)", firstCapabilityText(verification.ExecutionID), verification.ProfileVersion)
			}
		}
		return textResult(strings.TrimSpace(b.String()), false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolEnvironmentInvestigations,
		Description:      "List, open and resume investigations of the current environment. action=open creates an investigation case with a checklist (title, optional case_id, checks=[{check_id, question, required}]) bound to this conversation; repeating the same case_id returns the existing case. Opening is planning/tracking only: it runs no tool, touches no target and makes no authorization or scope claim. action=list returns id, case, status and checklist progress. action=resume with investigation_id attaches the case to this conversation (any model can continue it; the original conversation is kept as provenance). action=status shows the active checklist of this conversation.",
		ShortDescription: "List, open or resume environment investigations",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"action":           map[string]interface{}{"type": "string", "enum": []string{"list", "resume", "status", "open"}, "description": "Default list."},
				"investigation_id": map[string]interface{}{"type": "string", "description": "Investigation ID required for action=resume."},
				"case_id":          map[string]interface{}{"type": "string", "description": "action=open: optional stable case identifier (generated when empty); a repeat with the same case_id is idempotent."},
				"title":            map[string]interface{}{"type": "string", "description": "action=open: case title (required)."},
				"objective":        map[string]interface{}{"type": "string", "description": "action=open: optional objective text."},
				"checks": map[string]interface{}{"type": "array", "description": "action=open: checklist, 1-25 items.", "items": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"check_id": map[string]interface{}{"type": "string"},
						"question": map[string]interface{}{"type": "string"},
						"required": map[string]interface{}{"type": "boolean", "description": "Default true."},
					},
					"required": []string{"check_id", "question"},
				}},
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
		case "open":
			raw, _ := args["checks"].([]interface{})
			specs := make([]database.CheckSpec, 0, len(raw))
			for _, item := range raw {
				m, ok := item.(map[string]interface{})
				if !ok {
					return textResult("Error: every check must be an object with check_id and question", true), nil
				}
				required := true
				if v, ok := m["required"].(bool); ok {
					required = v
				}
				specs = append(specs, database.CheckSpec{CheckID: strArg(m, "check_id"), Question: strArg(m, "question"), Required: required})
			}
			inv, created, err := db.OpenEnvironmentInvestigation(env.ID, convID, strArg(args, "case_id"), strArg(args, "title"), strArg(args, "objective"), specs)
			if err != nil {
				return textResult("Error: "+err.Error(), true), nil
			}
			head := "Opened investigation " + inv.ID + " (case " + inv.CaseID + ") in this conversation. This only recorded the checklist; nothing was run."
			if !created {
				head = "Investigation case " + inv.CaseID + " already exists (id " + inv.ID + "); no new case was created."
			}
			return textResult(head+"\n\n"+formatInvestigationChecklist(db, inv.ID), false), nil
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
		Description:      "Work Memory: the environment's durable objectives and work items. The work belongs to the environment, not this conversation. action=list returns ready and claimed items with IDs (each shows outcome and stage status). action=claim takes a ready item with a lease for THIS conversation; only the claiming conversation can heartbeat, release, complete, block, cancel or update_stage. action=create records a new work item (optionally under an objective, with dependencies and stages). action=complete records a durable result and evidence IDs; the system classifies the outcome as completed/partial/inconclusive/failed based on stages executed and evidence provided. action=update_stage records a stage's execution status (not_started, executed, blocked, failed, skipped, not_completed). If your conversation ends, another conversation can claim the item after the lease expires.",
		ShortDescription: "List, claim and complete environment-owned work",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"action":         map[string]interface{}{"type": "string", "enum": []string{"list", "create", "claim", "heartbeat", "release", "complete", "block", "unblock", "cancel", "update_stage"}, "description": "Default list."},
				"work_item_id":   map[string]interface{}{"type": "string", "description": "Target work item for non-list actions."},
				"objective_id":   map[string]interface{}{"type": "string", "description": "Objective for action=create or list filter."},
				"title":          map[string]interface{}{"type": "string", "description": "Title for action=create."},
				"description":    map[string]interface{}{"type": "string", "description": "Description for action=create."},
				"kind":           map[string]interface{}{"type": "string", "description": "investigation, verification, remediation, reporting or generic."},
				"priority":       map[string]interface{}{"type": "integer", "description": "Higher runs first."},
				"dependencies":   map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Work item IDs that must finish first."},
				"stages":         map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "object", "properties": map[string]interface{}{"name": map[string]interface{}{"type": "string"}, "status": map[string]interface{}{"type": "string"}}}, "description": "Methodology stages for action=create. Each stage gets tracked independently."},
				"stage_name":     map[string]interface{}{"type": "string", "description": "Stage name for action=update_stage."},
				"stage_status":   map[string]interface{}{"type": "string", "enum": []string{"not_started", "executed", "blocked", "failed", "skipped", "not_completed"}, "description": "Stage status for action=update_stage."},
				"result":         map[string]interface{}{"type": "string", "description": "Outcome summary for action=complete."},
				"evidence_ids":   map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Evidence produced by action=complete."},
				"reason":         map[string]interface{}{"type": "string", "description": "Reason for block, unblock, release, cancel, or stage failure."},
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
			var stages []database.WorkStage
			if raw, ok := args["stages"].([]interface{}); ok {
				for _, s := range raw {
					if m, ok := s.(map[string]interface{}); ok {
						stages = append(stages, database.WorkStage{
							Name:   strArg(m, "name"),
							Status: strArg(m, "status"),
						})
					}
				}
			}
			item, err := db.CreateEnvironmentWorkItem(env.ID, database.CreateWorkItemInput{
				ObjectiveID:  strings.TrimSpace(strArg(args, "objective_id")),
				Title:        strings.TrimSpace(strArg(args, "title")),
				Description:  strArg(args, "description"),
				Kind:         strings.TrimSpace(strArg(args, "kind")),
				Priority:     intArg(args, "priority", 0),
				Stages:       stages,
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
			runID := agent.RunIDFromContext(ctx)
			item, err = db.ClaimEnvironmentWorkItem(env.ID, workItemID, actor, convID, runID, lease)
		case "heartbeat":
			item, err = db.HeartbeatEnvironmentWorkItem(env.ID, workItemID, actor, convID, lease)
		case "release":
			item, err = db.ReleaseEnvironmentWorkItem(env.ID, workItemID, actor, convID, strArg(args, "reason"))
		case "complete":
			evidenceIDs := stringListArg(args, "evidence_ids")
			if len(evidenceIDs) == 0 {
				current, gerr := db.GetEnvironmentWorkItem(env.ID, workItemID)
				if gerr == nil && current != nil && current.ClaimGeneration > 0 {
					if execIDs, lerr := db.WorkItemExecutionIDs(env.ID, workItemID, current.ClaimGeneration); lerr == nil && len(execIDs) > 0 {
						evidenceIDs = execIDs
					}
				}
			}
			item, err = db.CompleteEnvironmentWorkItem(env.ID, workItemID, actor, convID, strArg(args, "result"), evidenceIDs)
		case "block":
			item, err = db.BlockEnvironmentWorkItem(env.ID, workItemID, actor, convID, strArg(args, "reason"))
		case "unblock":
			item, err = db.UnblockEnvironmentWorkItem(env.ID, workItemID, actor, convID, strArg(args, "reason"))
		case "cancel":
			item, err = db.CancelEnvironmentWorkItem(env.ID, workItemID, actor, convID, strArg(args, "reason"))
		case "update_stage":
			item, err = db.UpdateWorkItemStage(env.ID, workItemID, actor, convID, strArg(args, "stage_name"), strArg(args, "stage_status"), strArg(args, "reason"))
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
		Description:      "Controlled retrieval from the current environment's persistent memory. Returns token-bounded, provenance-tagged items instead of a transcript dump. Choose kinds (work, objective, investigation, evidence, fact, hypothesis, work_event, activity, capability, observation, link), an optional substring query, and a token budget. 'observation' returns artifact-derived schema/security facts with artifact provenance; 'link' returns provenance-preserving cross-artifact relationships. Inferred items are opt-in and the environment's observation policy may further restrict them. Defaults: all kinds, 20 items, 2000 tokens. The read is audited as context.retrieved.",
		ShortDescription: "Retrieve bounded environment context with provenance",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"kinds":             map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Kinds to search; defaults to all."},
				"query":             map[string]interface{}{"type": "string", "description": "Optional substring filter."},
				"limit":             map[string]interface{}{"type": "integer", "description": "Max candidates (default 20, max 100)."},
				"token_budget":      map[string]interface{}{"type": "integer", "description": "Max estimated tokens (default 2000, max 16000)."},
				"purpose":           map[string]interface{}{"type": "string", "description": "Why the context is needed; recorded in the audit."},
				"include_inferred":  map[string]interface{}{"type": "boolean", "description": "Include INFERRED observations (default false: OBSERVED and VALIDATED only)."},
				"include_sensitive": map[string]interface{}{"type": "boolean", "description": "Request observations derived from secret-classified artifacts. The environment observation policy decides whether this caller may receive them."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		env, err := currentEnvironment(db, ctx)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		opts := database.RetrievalOptions{
			Purpose:          strArg(args, "purpose"),
			Query:            strArg(args, "query"),
			Kinds:            stringListArg(args, "kinds"),
			Limit:            intArg(args, "limit", 0),
			TokenBudget:      intArg(args, "token_budget", 0),
			IncludeInferred:  boolArg(args, "include_inferred"),
			IncludeSensitive: boolArg(args, "include_sensitive"),
		}
		pack, err := db.RetrieveEnvironmentContext(env.ID, opts, conversationIDUser(ctx), conversationIDFromToolCtx(ctx))
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		return textResult(formatContextPack(pack), false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolEnvironmentObjective,
		Description:      "Environment objectives: the durable goals work items exist to achieve. action=list returns objectives; action=get returns one; action=create records a goal; action=update changes status, text or priority with optimistic versioning. Objectives are environment-owned; the creating conversation is provenance only. Prefer creating an objective before a multi-step campaign and close it as achieved or abandoned when the work ends.",
		ShortDescription: "List, create and update environment objectives",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"action":              map[string]interface{}{"type": "string", "enum": []string{"list", "get", "create", "update"}, "description": "Default list."},
				"objective_id":        map[string]interface{}{"type": "string", "description": "Required for get and update."},
				"title":               map[string]interface{}{"type": "string", "description": "Objective title for create."},
				"description":         map[string]interface{}{"type": "string", "description": "Objective detail."},
				"status":              map[string]interface{}{"type": "string", "description": "proposed, active, blocked, achieved or abandoned."},
				"priority":            map[string]interface{}{"type": "integer", "description": "Higher runs first."},
				"acceptance_criteria": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "What proves the objective is achieved."},
				"if_version":          map[string]interface{}{"type": "integer", "description": "Optimistic version for update."},
				"include_closed":      map[string]interface{}{"type": "boolean", "description": "For list: include achieved and abandoned objectives."},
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
		actor := conversationIDUser(ctx)
		convID := conversationIDFromToolCtx(ctx)
		switch action {
		case "list":
			objectives, err := db.ListEnvironmentObjectives(env.ID, strings.ToLower(strings.TrimSpace(strArg(args, "status"))), 100)
			if err != nil {
				return textResult("Error: "+err.Error(), true), nil
			}
			includeClosed := boolArg(args, "include_closed")
			var b strings.Builder
			fmt.Fprintf(&b, "Objectives in environment %s (%s):\n", env.Name, env.ID)
			printed := 0
			for _, o := range objectives {
				if !includeClosed && (o.Status == database.ObjectiveStatusAchieved || o.Status == database.ObjectiveStatusAbandoned) {
					continue
				}
				fmt.Fprintf(&b, "- %s | %s | %s | priority %d | v%d\n", o.ID, o.Title, o.Status, o.Priority, o.Version)
				printed++
			}
			if printed == 0 {
				b.WriteString("(no objectives)\n")
			}
			return textResult(strings.TrimSpace(b.String()), false), nil
		case "get":
			objective, err := db.GetEnvironmentObjective(env.ID, strings.TrimSpace(strArg(args, "objective_id")))
			if err != nil {
				return textResult("Error: "+err.Error(), true), nil
			}
			return textResult(formatObjective(objective), false), nil
		case "create":
			objective, err := db.CreateEnvironmentObjective(env.ID, database.CreateObjectiveInput{
				Title:              strings.TrimSpace(strArg(args, "title")),
				Description:        strArg(args, "description"),
				Status:             strArg(args, "status"),
				Priority:           intArg(args, "priority", 0),
				AcceptanceCriteria: stringListArg(args, "acceptance_criteria"),
			}, actor)
			if err != nil {
				return textResult("Error: "+err.Error(), true), nil
			}
			_ = db.RecordEnvironmentWorkEvent(env.ID, "", objective.ID, "objective.created", actor, convID, map[string]string{"title": objective.Title})
			return textResult(formatObjective(objective), false), nil
		case "update":
			priority := intArg(args, "priority", 0)
			var priorityPtr *int
			if _, ok := args["priority"]; ok {
				priorityPtr = &priority
			}
			objective, err := db.UpdateEnvironmentObjective(env.ID, strings.TrimSpace(strArg(args, "objective_id")), strArg(args, "status"),
				strArg(args, "title"), strArg(args, "description"), priorityPtr, intArg(args, "if_version", 0), actor, convID)
			if err != nil {
				return textResult("Error: "+err.Error(), true), nil
			}
			return textResult(formatObjective(objective), false), nil
		default:
			return textResult("unknown action "+action, true), nil
		}
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolCampaignCreate,
		Description:      "Bootstrap an environment-owned campaign from a strict template: creates an environment (or reuses one the caller manages), creates an objective, then creates a dependency-ordered work plan. Optionally discovers capabilities (discovery only; they still need install/validate/promote/approve/activate) and sets the initial policy. The current conversation is attached to the environment so this chat becomes a worker inside it. Use this instead of ad-hoc setup; the template and every created record are audited. Limits: 25 work items, 20 capabilities.",
		ShortDescription: "Create an environment, objective and dependency-ordered work plan",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"name":                  map[string]interface{}{"type": "string", "description": "New environment name; required unless environment_id is set."},
				"description":           map[string]interface{}{"type": "string", "description": "Campaign scope and constraints."},
				"environment_id":        map[string]interface{}{"type": "string", "description": "Reuse an existing environment the caller can manage."},
				"objective_title":       map[string]interface{}{"type": "string", "description": "Required campaign goal."},
				"objective_description": map[string]interface{}{"type": "string", "description": "Goal detail."},
				"acceptance_criteria":   map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "What proves the campaign succeeded."},
				"work_plan": map[string]interface{}{
					"type":        "array",
					"description": "Ordered work items. Each item: title, description, kind (investigation|verification|remediation|reporting|generic), priority, depends_on (earlier indexes).",
					"items": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"title":       map[string]interface{}{"type": "string"},
							"description": map[string]interface{}{"type": "string"},
							"kind":        map[string]interface{}{"type": "string"},
							"priority":    map[string]interface{}{"type": "integer"},
							"depends_on":  map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "integer"}},
						},
					},
				},
				"capabilities": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Capability/tool names to record as discovered."},
				"policy": map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"run_token_budget":          map[string]interface{}{"type": "integer"},
						"budget_tokens_total":       map[string]interface{}{"type": "integer"},
						"max_concurrent_executions": map[string]interface{}{"type": "integer"},
						"approval_mode":             map[string]interface{}{"type": "string"},
					},
				},
				"attach_conversation": map[string]interface{}{"type": "boolean", "description": "Attach this conversation to the campaign environment (default true)."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok || strings.TrimSpace(principal.UserID) == "" {
			return textResult("Error: no authenticated principal", true), nil
		}
		convID := conversationIDFromToolCtx(ctx)
		if convID == "" {
			return textResult("Error: campaign_create requires a conversation", true), nil
		}
		writeScope := principal.ScopeFor("project:write")

		objectiveTitle := strings.TrimSpace(strArg(args, "objective_title"))
		if objectiveTitle == "" {
			return textResult("objective_title is required", true), nil
		}
		plan, err := parseCampaignPlan(args["work_plan"])
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}
		if len(plan) > 25 {
			return textResult("work_plan is limited to 25 items", true), nil
		}
		capabilities := stringListArg(args, "capabilities")
		if len(capabilities) > 20 {
			return textResult("capabilities is limited to 20 entries", true), nil
		}

		envID := strings.TrimSpace(strArg(args, "environment_id"))
		createdEnvironment := false
		var env *database.Environment
		if envID == "" {
			name := strings.TrimSpace(strArg(args, "name"))
			if name == "" {
				return textResult("name is required when environment_id is not set", true), nil
			}
			env, err = db.CreateEnvironment(principal.UserID, name, strArg(args, "description"))
			if err != nil {
				return textResult("Error: "+err.Error(), true), nil
			}
			envID = env.ID
			createdEnvironment = true
		} else {
			env, err = db.GetEnvironment(envID)
			if err != nil {
				return textResult("Error: "+err.Error(), true), nil
			}
			if !db.UserCanManageEnvironment(envID, principal.UserID, writeScope) {
				return textResult("Error: you cannot manage environment "+envID, true), nil
			}
		}

		objective, err := db.CreateEnvironmentObjective(envID, database.CreateObjectiveInput{
			Title: objectiveTitle, Description: strArg(args, "objective_description"),
			AcceptanceCriteria: stringListArg(args, "acceptance_criteria"),
		}, principal.UserID)
		if err != nil {
			return textResult("Error: "+err.Error(), true), nil
		}

		var b strings.Builder
		fmt.Fprintf(&b, "Campaign created in environment %s (%s).\n", env.Name, envID)
		fmt.Fprintf(&b, "objective: %s | %s\n", objective.ID, objective.Title)
		created := make([]string, 0, len(plan))
		warnings := []string{}
		for i, entry := range plan {
			var dependencyIDs []string
			for _, idx := range entry.dependsOn {
				dependencyIDs = append(dependencyIDs, created[idx])
			}
			item, err := db.CreateEnvironmentWorkItem(envID, database.CreateWorkItemInput{
				ObjectiveID: objective.ID, Title: entry.title, Description: entry.description,
				Kind: entry.kind, Priority: entry.priority, Dependencies: dependencyIDs,
			}, principal.UserID, convID)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("work item %d (%s) failed: %v", i+1, entry.title, err))
				created = append(created, "")
				continue
			}
			created = append(created, item.ID)
			fmt.Fprintf(&b, "work item %d: %s | %s%s\n", i+1, item.ID, item.Title, readinessSuffix(item.Ready))
		}
		for _, tool := range capabilities {
			if _, err := db.DiscoverEnvironmentCapability(envID, tool, "campaign-template", "campaign:"+tool, "unversioned", "", nil, principal.UserID); err != nil {
				warnings = append(warnings, fmt.Sprintf("capability %s not discovered: %v", tool, err))
			}
		}
		if raw, ok := args["policy"].(map[string]interface{}); ok && raw != nil {
			policy, err := db.GetEnvironmentPolicy(envID)
			if err != nil {
				warnings = append(warnings, "policy not applied: "+err.Error())
			} else {
				policy.RunTokenBudget = intFromMap(raw, "run_token_budget")
				policy.BudgetTokensTotal = intFromMap(raw, "budget_tokens_total")
				policy.MaxConcurrentExecutions = intFromMap(raw, "max_concurrent_executions")
				if mode := strings.TrimSpace(strFromMap(raw, "approval_mode")); mode != "" {
					policy.ApprovalMode = mode
				}
				if _, err := db.UpdateEnvironmentPolicy(policy, principal.UserID, policy.Version); err != nil {
					warnings = append(warnings, "policy not applied: "+err.Error())
				}
			}
		}
		attach := true
		if v, ok := args["attach_conversation"].(bool); ok {
			attach = v
		}
		if attach {
			if _, err := db.AttachConversationToEnvironment(convID, envID, principal.UserID); err != nil {
				warnings = append(warnings, "conversation not attached: "+err.Error())
			}
		}
		detail, _ := json.Marshal(map[string]interface{}{
			"objective_id": objective.ID, "work_items": len(plan), "capabilities": capabilities,
			"created_environment": createdEnvironment,
		})
		if err := db.AppendEnvironmentAudit(envID, principal.UserID, "campaign.created", objective.ID, string(detail)); err != nil {
			warnings = append(warnings, "audit event not recorded: "+err.Error())
		}
		for _, warning := range warnings {
			fmt.Fprintf(&b, "warning: %s\n", warning)
		}
		b.WriteString("Capabilities, if discovered, are not executable until installed, validated, promoted, approved and activated. Work is claimed per conversation; claim an item before starting it.")
		return textResult(strings.TrimSpace(b.String()), false), nil
	})
}

type campaignPlanEntry struct {
	title       string
	description string
	kind        string
	priority    int
	dependsOn   []int
}

func parseCampaignPlan(raw interface{}) ([]campaignPlanEntry, error) {
	rows, ok := raw.([]interface{})
	if !ok || len(rows) == 0 {
		if raw == nil {
			return nil, nil
		}
		return nil, fmt.Errorf("work_plan must be an array")
	}
	out := make([]campaignPlanEntry, 0, len(rows))
	for i, row := range rows {
		entry, ok := row.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("work_plan[%d] must be an object", i)
		}
		title := strings.TrimSpace(strFromMap(entry, "title"))
		if title == "" {
			return nil, fmt.Errorf("work_plan[%d].title is required", i)
		}
		kind := strings.ToLower(strings.TrimSpace(strFromMap(entry, "kind")))
		if kind == "" {
			kind = database.WorkKindGeneric
		}
		switch kind {
		case database.WorkKindInvestigation, database.WorkKindVerification, database.WorkKindRemediation, database.WorkKindReporting, database.WorkKindGeneric:
		default:
			return nil, fmt.Errorf("work_plan[%d].kind %q is not valid", i, kind)
		}
		var deps []int
		if rawDeps, ok := entry["depends_on"].([]interface{}); ok {
			for _, rawIdx := range rawDeps {
				idx, ok := rawIdx.(float64)
				if !ok || int(idx) < 0 || int(idx) >= i {
					return nil, fmt.Errorf("work_plan[%d].depends_on must reference earlier indexes", i)
				}
				deps = append(deps, int(idx))
			}
		}
		out = append(out, campaignPlanEntry{
			title: title, description: strFromMap(entry, "description"), kind: kind,
			priority: intFromMap(entry, "priority"), dependsOn: deps,
		})
	}
	return out, nil
}

func formatObjective(o *database.EnvironmentObjective) string {
	if o == nil {
		return "objective: (none)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "objective: %s | %s | %s | priority %d | v%d\n", o.ID, o.Title, o.Status, o.Priority, o.Version)
	if o.Description != "" {
		fmt.Fprintf(&b, "description: %s\n", truncateRunes(o.Description, 300))
	}
	if len(o.AcceptanceCriteria) > 0 {
		fmt.Fprintf(&b, "acceptance: %s\n", strings.Join(o.AcceptanceCriteria, "; "))
	}
	if o.ConversationID != "" {
		fmt.Fprintf(&b, "created in chat: %s\n", o.ConversationID)
	}
	b.WriteString("Objectives are environment-owned; closing the conversation does not close the objective.")
	return strings.TrimSpace(b.String())
}

func readinessSuffix(ready bool) string {
	if ready {
		return " (ready)"
	}
	return " (waiting on dependencies)"
}

func strFromMap(m map[string]interface{}, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func intFromMap(m map[string]interface{}, key string) int {
	switch v := m[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	default:
		return 0
	}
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
		outcomeStr := ""
		if item.Outcome != "" {
			outcomeStr = " | outcome=" + item.Outcome
		}
		fmt.Fprintf(&b, "- %s | %s | %s | %s%s | priority %d%s\n", item.ID, item.Title, item.Kind, item.Status, outcomeStr, item.Priority, ready)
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
		if len(item.Stages) > 0 {
			var parts []string
			for _, s := range item.Stages {
				part := s.Name + "=" + s.Status
				if s.Reason != "" {
					part += " (" + truncateRunes(s.Reason, 60) + ")"
				}
				parts = append(parts, part)
			}
			fmt.Fprintf(&b, "  stages: %s\n", strings.Join(parts, ", "))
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

func redactProxyURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User == nil {
		return raw
	}
	username := parsed.User.Username()
	if _, hasPassword := parsed.User.Password(); hasPassword {
		return parsed.Scheme + "://" + username + ":***@" + parsed.Host + parsed.RequestURI()
	}
	return parsed.Scheme + "://" + username + "@" + parsed.Host + parsed.RequestURI()
}
