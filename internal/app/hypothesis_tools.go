package app

import (
	"context"
	"fmt"
	"strings"

	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"

	"go.uber.org/zap"
)

func registerHypothesisTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	registerCreateHypothesisTool(mcpServer, db, logger)
	registerListHypothesesTool(mcpServer, db, logger)
	registerLinkHypothesisEvidenceTool(mcpServer, db, logger)
	registerAddApplicabilityCheckTool(mcpServer, db, logger)
	registerSetHypothesisStatusTool(mcpServer, db, logger)
	registerPromoteHypothesisTool(mcpServer, db, logger)
	if logger != nil {
		logger.Debug("Hypothesis MCP tools registered", zap.Strings("tools", []string{
			builtin.ToolCreateHypothesis,
			builtin.ToolListHypotheses,
			builtin.ToolLinkHypothesisEvidence,
			builtin.ToolAddApplicabilityCheck,
			builtin.ToolSetHypothesisStatus,
			builtin.ToolPromoteHypothesis,
		}))
	}
}

func engagementIDFromToolCtx(db *database.DB, ctx context.Context) (string, error) {
	convID := conversationIDFromToolCtx(ctx)
	if convID == "" {
		return "", fmt.Errorf("cannot determine the current conversation")
	}
	eid, err := db.ConversationEngagementID(convID)
	if err != nil || strings.TrimSpace(eid) == "" {
		return "", fmt.Errorf("current conversation is not bound to an engagement")
	}
	return eid, nil
}

func registerCreateHypothesisTool(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	tool := mcp.Tool{
		Name:             builtin.ToolCreateHypothesis,
		Description:      "Create a hypothesis about a suspected vulnerability or security issue. A hypothesis is an open question to be investigated — it tracks uncertainty explicitly. Create one when you suspect something but have not yet confirmed it. The hypothesis starts in 'open' status; link evidence and applicability checks before promoting it to a finding.",
		ShortDescription: "Create a hypothesis for investigation",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"title": map[string]interface{}{
					"type":        "string",
					"description": "Short title for the hypothesis, e.g. 'SQL injection in /api/login email parameter'",
				},
				"description": map[string]interface{}{
					"type":        "string",
					"description": "Detailed description: what you suspect, why, and what would need to be true for this to be a real vulnerability",
				},
			},
			"required": []string{"title"},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		eid, err := engagementIDFromToolCtx(db, ctx)
		if err != nil {
			return textResult(err.Error(), true), nil
		}
		title := strings.TrimSpace(strArg(args, "title"))
		if title == "" {
			return textResult("title is required", true), nil
		}
		h := &database.Hypothesis{
			EngagementID:   eid,
			ConversationID: conversationIDFromToolCtx(ctx),
			Title:          title,
			Description:    strings.TrimSpace(strArg(args, "description")),
			CreatedBy:      "model",
		}
		h, err = db.CreateHypothesis(h)
		if err != nil {
			return textResult(fmt.Sprintf("failed to create hypothesis: %v", err), true), nil
		}
		return textResult(fmt.Sprintf("Hypothesis created: %s (id: %s, status: open). Next: link evidence with %s or run applicability checks with %s.",
			h.Title, h.ID, builtin.ToolLinkHypothesisEvidence, builtin.ToolAddApplicabilityCheck), false), nil
	})
}

func registerListHypothesesTool(mcpServer *mcp.Server, db *database.DB, _ *zap.Logger) {
	tool := mcp.Tool{
		Name:             builtin.ToolListHypotheses,
		Description:      "List all hypotheses for the current engagement. Shows status (open/supported/refuted/inconclusive/promoted), evidence count, and applicability check results.",
		ShortDescription: "List hypotheses for the current engagement",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"status": map[string]interface{}{
					"type":        "string",
					"description": "Filter by status: open, supported, refuted, inconclusive, promoted. Empty returns all.",
					"enum":        []string{"", "open", "supported", "refuted", "inconclusive", "promoted"},
				},
			},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		eid, err := engagementIDFromToolCtx(db, ctx)
		if err != nil {
			return textResult(err.Error(), true), nil
		}
		all, err := db.ListHypotheses(eid)
		if err != nil {
			return textResult(fmt.Sprintf("failed to list hypotheses: %v", err), true), nil
		}
		filter := strings.TrimSpace(strArg(args, "status"))
		var out []*database.Hypothesis
		for _, h := range all {
			if filter == "" || h.Status == filter {
				out = append(out, h)
			}
		}
		if len(out) == 0 {
			return textResult("No hypotheses found.", false), nil
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("%d hypothesis(es):\n\n", len(out)))
		for _, h := range out {
			sb.WriteString(fmt.Sprintf("- [%s] %s (id: %s)", h.Status, h.Title, h.ID))
			if h.VulnerabilityID != "" {
				sb.WriteString(fmt.Sprintf(" → finding %s", h.VulnerabilityID))
			}
			sb.WriteString("\n")
			if h.Description != "" {
				sb.WriteString(fmt.Sprintf("  %s\n", h.Description))
			}
		}
		return textResult(sb.String(), false), nil
	})
}

func registerLinkHypothesisEvidenceTool(mcpServer *mcp.Server, db *database.DB, _ *zap.Logger) {
	tool := mcp.Tool{
		Name:             builtin.ToolLinkHypothesisEvidence,
		Description:      "Link evidence to a hypothesis with a stance: 'supports' (evidence consistent with the hypothesis), 'refutes' (evidence contradicts the hypothesis), or 'context' (background information). Both must belong to the same engagement.",
		ShortDescription: "Link evidence to a hypothesis",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"hypothesis_id": map[string]interface{}{
					"type":        "string",
					"description": "ID of the hypothesis",
				},
				"evidence_id": map[string]interface{}{
					"type":        "string",
					"description": "ID of the evidence to link (from [evidence: <id>] annotations in tool results)",
				},
				"stance": map[string]interface{}{
					"type":        "string",
					"description": "How this evidence relates to the hypothesis",
					"enum":        []string{"supports", "refutes", "context"},
				},
			},
			"required": []string{"hypothesis_id", "evidence_id", "stance"},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		hid := strings.TrimSpace(strArg(args, "hypothesis_id"))
		eid := strings.TrimSpace(strArg(args, "evidence_id"))
		stance := strings.TrimSpace(strArg(args, "stance"))
		if err := db.LinkHypothesisEvidence(hid, eid, stance); err != nil {
			return textResult(fmt.Sprintf("failed to link evidence: %v", err), true), nil
		}
		return textResult(fmt.Sprintf("Evidence %s linked to hypothesis %s with stance '%s'.", eid, hid, stance), false), nil
	})
}

func registerAddApplicabilityCheckTool(mcpServer *mcp.Server, db *database.DB, _ *zap.Logger) {
	tool := mcp.Tool{
		Name:             builtin.ToolAddApplicabilityCheck,
		Description:      "Record an applicability check for a hypothesis. An applicability check determines whether the suspected vulnerability type applies to the target based on observed facts. At least one 'applies' check is required before a hypothesis can be promoted to a finding.",
		ShortDescription: "Record an applicability check for a hypothesis",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"hypothesis_id": map[string]interface{}{
					"type":        "string",
					"description": "ID of the hypothesis",
				},
				"check_kind": map[string]interface{}{
					"type":        "string",
					"description": "What was checked, e.g. 'version_check', 'config_review', 'parameter_test', 'banner_analysis'",
				},
				"result": map[string]interface{}{
					"type":        "string",
					"description": "Result of the check",
					"enum":        []string{"applies", "does_not_apply", "unknown"},
				},
				"reason": map[string]interface{}{
					"type":        "string",
					"description": "Explanation of why the check produced this result",
				},
				"target_observation_id": map[string]interface{}{
					"type":        "string",
					"description": "Optional: ID of a tool observation that triggered this check",
				},
			},
			"required": []string{"hypothesis_id", "check_kind", "result"},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		c := &database.ApplicabilityCheck{
			HypothesisID:        strings.TrimSpace(strArg(args, "hypothesis_id")),
			CheckKind:           strings.TrimSpace(strArg(args, "check_kind")),
			Result:              strings.TrimSpace(strArg(args, "result")),
			Reason:              strings.TrimSpace(strArg(args, "reason")),
			TargetObservationID: strings.TrimSpace(strArg(args, "target_observation_id")),
		}
		if c.Result == "applies" && c.TargetObservationID == "" {
			return textResult("target_observation_id is required when result is 'applies' — the check must be grounded to an actual observation", true), nil
		}
		c, err := db.AddApplicabilityCheck(c)
		if err != nil {
			return textResult(fmt.Sprintf("failed to add applicability check: %v", err), true), nil
		}
		warning := ""
		if c.TargetObservationID == "" {
			warning = " Note: no target_observation_id provided — link to an observation for stronger evidence."
		}
		return textResult(fmt.Sprintf("Applicability check recorded (id: %s): %s → %s. %s%s",
			c.ID, c.CheckKind, c.Result, c.Reason, warning), false), nil
	})
}

func registerSetHypothesisStatusTool(mcpServer *mcp.Server, db *database.DB, _ *zap.Logger) {
	tool := mcp.Tool{
		Name:             builtin.ToolSetHypothesisStatus,
		Description:      "Change a hypothesis status. Use 'supported' when evidence confirms it, 'refuted' when evidence disproves it (requires reason), 'inconclusive' when investigation found no clear answer (requires reason), or 'open' to reopen. To create a finding from a supported hypothesis, use promote_hypothesis instead.",
		ShortDescription: "Update hypothesis status",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"hypothesis_id": map[string]interface{}{
					"type":        "string",
					"description": "ID of the hypothesis",
				},
				"status": map[string]interface{}{
					"type":        "string",
					"description": "New status",
					"enum":        []string{"open", "supported", "refuted", "inconclusive"},
				},
				"reason": map[string]interface{}{
					"type":        "string",
					"description": "Required for refuted and inconclusive: explanation",
				},
			},
			"required": []string{"hypothesis_id", "status"},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		hid := strings.TrimSpace(strArg(args, "hypothesis_id"))
		status := strings.TrimSpace(strArg(args, "status"))
		reason := strings.TrimSpace(strArg(args, "reason"))
		if err := db.SetHypothesisStatus(hid, status, reason); err != nil {
			return textResult(fmt.Sprintf("failed to set status: %v", err), true), nil
		}
		return textResult(fmt.Sprintf("Hypothesis %s status set to '%s'.", hid, status), false), nil
	})
}

func registerPromoteHypothesisTool(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	tool := mcp.Tool{
		Name:             builtin.ToolPromoteHypothesis,
		Description:      "Promote a hypothesis to a confirmed finding (vulnerability). Requirements: at least one applicability check with result 'applies', and at least one linked evidence row with stance 'supports' that is tool-origin with a real tool_execution_id. This is the preferred path for creating findings — investigate via hypotheses, then promote once confirmed.",
		ShortDescription: "Promote a confirmed hypothesis to a finding",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"hypothesis_id": map[string]interface{}{
					"type":        "string",
					"description": "ID of the hypothesis to promote",
				},
				"severity": map[string]interface{}{
					"type":        "string",
					"description": "Severity for the finding: critical, high, medium, low, info",
					"enum":        []string{"critical", "high", "medium", "low", "info"},
				},
			},
			"required": []string{"hypothesis_id", "severity"},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		hid := strings.TrimSpace(strArg(args, "hypothesis_id"))
		severity := strings.TrimSpace(strArg(args, "severity"))
		v, err := db.PromoteHypothesis(hid, severity)
		if err != nil {
			return textResult(fmt.Sprintf("promotion failed: %v", err), true), nil
		}
		return textResult(fmt.Sprintf("Hypothesis promoted to finding: %s (id: %s, severity: %s, source_status: linked).",
			v.Title, v.ID, v.Severity), false), nil
	})
}

