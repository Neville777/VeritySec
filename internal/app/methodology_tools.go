package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"

	"go.uber.org/zap"
)

func registerMethodologyTools(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	registerRecordMethodologyTool(mcpServer, db, logger)
	registerSearchMethodologyTool(mcpServer, db, logger)
	registerRateMethodologyTool(mcpServer, db, logger)
	registerDeprecateMethodologyTool(mcpServer, db, logger)
	if logger != nil {
		logger.Debug("Learned methodology MCP tools registered")
	}
}

func registerRecordMethodologyTool(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	tool := mcp.Tool{
		Name: builtin.ToolRecordMethodology,
		Description: "Record a learned methodology that worked during this engagement. Store reusable attack techniques, " +
			"testing approaches, or investigation patterns so they can be retrieved and applied in future engagements. " +
			"Include specific steps, preconditions, and success indicators. The methodology starts as 'provisional' and " +
			"progresses through tested → validated → trusted as it succeeds across distinct engagements.",
		ShortDescription: "Record a reusable testing methodology",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"title": map[string]interface{}{
					"type":        "string",
					"description": "Descriptive title, e.g. 'JWT None Algorithm Bypass for OAuth Endpoints'",
				},
				"category": map[string]interface{}{
					"type":        "string",
					"description": "Category: authentication, injection, file_upload, ssrf, idor, privilege_escalation, information_disclosure, misconfiguration, cryptography, general",
				},
				"technique": map[string]interface{}{
					"type":        "string",
					"description": "Specific technique name, e.g. 'JWT none algorithm', 'blind SQL injection via time delay'",
				},
				"description": map[string]interface{}{
					"type":        "string",
					"description": "What this methodology does and when to use it",
				},
				"steps": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Ordered list of steps to execute this methodology",
				},
				"preconditions": map[string]interface{}{
					"type":        "string",
					"description": "What must be true for this methodology to apply (target technology, access level, etc.)",
				},
				"success_indicators": map[string]interface{}{
					"type":        "string",
					"description": "How to know the methodology succeeded (observable outcomes)",
				},
			},
			"required": []string{"title", "description", "steps"},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		convID := conversationIDFromToolCtx(ctx)
		engID, _ := db.ConversationEngagementID(convID)

		var steps []string
		if s, ok := args["steps"]; ok {
			raw, _ := json.Marshal(s)
			_ = json.Unmarshal(raw, &steps)
		}

		m := &database.LearnedMethodology{
			Title:                strings.TrimSpace(strArg(args, "title")),
			Category:             strings.TrimSpace(strArg(args, "category")),
			Technique:            strings.TrimSpace(strArg(args, "technique")),
			Description:          strings.TrimSpace(strArg(args, "description")),
			Steps:                steps,
			Preconditions:        strings.TrimSpace(strArg(args, "preconditions")),
			SuccessIndicators:    strings.TrimSpace(strArg(args, "success_indicators")),
			SourceEngagementID:   engID,
			SourceConversationID: convID,
		}
		created, err := db.CreateMethodology(m)
		if err != nil {
			return textResult(fmt.Sprintf("failed to record methodology: %v", err), true), nil
		}
		return textResult(fmt.Sprintf("Methodology recorded: '%s' (id: %s, trust: %s). It will become 'trusted' after repeated successful use.", created.Title, created.ID, created.TrustLevel), false), nil
	})
}

func registerSearchMethodologyTool(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	tool := mcp.Tool{
		Name: builtin.ToolSearchMethodology,
		Description: "Search for previously learned methodologies. Use this before starting a new test to check if a " +
			"relevant approach was already discovered in a past engagement. Trusted methodologies have been validated " +
			"across multiple engagements; provisional ones are from a single engagement.",
		ShortDescription: "Search learned methodologies",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"category": map[string]interface{}{
					"type":        "string",
					"description": "Filter by category (optional)",
				},
				"technique": map[string]interface{}{
					"type":        "string",
					"description": "Filter by technique name (partial match, optional)",
				},
				"query": map[string]interface{}{
					"type":        "string",
					"description": "Free-text search across title, description, and preconditions (optional)",
				},
			},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		results, err := db.SearchMethodologies(
			strings.TrimSpace(strArg(args, "category")),
			strings.TrimSpace(strArg(args, "technique")),
			strings.TrimSpace(strArg(args, "query")),
			10,
		)
		if err != nil {
			return textResult(fmt.Sprintf("search failed: %v", err), true), nil
		}
		if len(results) == 0 {
			return textResult("No methodologies found matching the criteria.", false), nil
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("%d methodology(ies) found:\n\n", len(results)))
		for i, m := range results {
			sb.WriteString(fmt.Sprintf("%d. [%s] %s (id: %s)\n", i+1, m.TrustLevel, m.Title, m.ID))
			sb.WriteString(fmt.Sprintf("   Category: %s | Technique: %s\n", m.Category, m.Technique))
			sb.WriteString(fmt.Sprintf("   Success: %d | Failure: %d\n", m.SuccessCount, m.FailureCount))
			sb.WriteString(fmt.Sprintf("   Description: %s\n", m.Description))
			if m.Preconditions != "" {
				sb.WriteString(fmt.Sprintf("   Preconditions: %s\n", m.Preconditions))
			}
			if len(m.Steps) > 0 {
				sb.WriteString("   Steps:\n")
				for j, step := range m.Steps {
					sb.WriteString(fmt.Sprintf("     %d. %s\n", j+1, step))
				}
			}
			if m.SuccessIndicators != "" {
				sb.WriteString(fmt.Sprintf("   Success indicators: %s\n", m.SuccessIndicators))
			}
			sb.WriteString("\n")
		}
		return textResult(sb.String(), false), nil
	})
}

func registerRateMethodologyTool(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	tool := mcp.Tool{
		Name: builtin.ToolRateMethodology,
		Description: "Rate a methodology after using it in the current engagement. Each engagement can rate a " +
			"methodology once (updates on re-rate). Trust promotion requires successes from multiple distinct " +
			"engagements, not repeated calls. Provide tool_execution_id or evidence_id when available to " +
			"establish that the methodology was actually executed, not merely discussed.",
		ShortDescription: "Rate a methodology's outcome",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"methodology_id": map[string]interface{}{
					"type":        "string",
					"description": "ID of the methodology to rate",
				},
				"success": map[string]interface{}{
					"type":        "boolean",
					"description": "true if the methodology worked, false if it failed or did not apply",
				},
				"tool_execution_id": map[string]interface{}{
					"type":        "string",
					"description": "ID of the tool execution that used this methodology (recommended for trust)",
				},
				"evidence_id": map[string]interface{}{
					"type":        "string",
					"description": "ID of the evidence record supporting this rating (recommended for trust)",
				},
				"notes": map[string]interface{}{
					"type":        "string",
					"description": "Brief notes on what happened (target, conditions, outcome details)",
				},
			},
			"required": []string{"methodology_id", "success"},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		id := strings.TrimSpace(strArg(args, "methodology_id"))
		if id == "" {
			return textResult("methodology_id is required", true), nil
		}
		success := false
		if v, ok := args["success"]; ok {
			if b, ok := v.(bool); ok {
				success = b
			}
		}

		convID := conversationIDFromToolCtx(ctx)
		engID, _ := db.ConversationEngagementID(convID)

		rating := &database.MethodologyRating{
			EngagementID:    engID,
			Success:         success,
			ToolExecutionID: strings.TrimSpace(strArg(args, "tool_execution_id")),
			EvidenceID:      strings.TrimSpace(strArg(args, "evidence_id")),
			Notes:           strings.TrimSpace(strArg(args, "notes")),
		}

		if err := db.RateMethodologyWithContext(id, rating); err != nil {
			return textResult(fmt.Sprintf("failed to rate methodology: %v", err), true), nil
		}
		outcome := "failure"
		if success {
			outcome = "success"
		}
		m, _ := db.GetMethodology(id)
		trustInfo := ""
		if m != nil {
			trustInfo = fmt.Sprintf(" (trust: %s, success: %d, failure: %d)", m.TrustLevel, m.SuccessCount, m.FailureCount)
		}
		scopeInfo := ""
		if engID != "" {
			scopeInfo = fmt.Sprintf(" Scoped to engagement %s.", engID)
		}
		return textResult(fmt.Sprintf("Methodology %s rated as %s%s.%s", id, outcome, trustInfo, scopeInfo), false), nil
	})
}

func registerDeprecateMethodologyTool(mcpServer *mcp.Server, db *database.DB, logger *zap.Logger) {
	tool := mcp.Tool{
		Name: builtin.ToolDeprecateMethodology,
		Description: "Deprecate a methodology that is no longer reliable, applicable, or safe to use. " +
			"Deprecated methodologies are excluded from search results. Use this when a methodology " +
			"produced false positives, targets a patched vulnerability, or is superseded by a better approach.",
		ShortDescription: "Deprecate a methodology",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"methodology_id": map[string]interface{}{
					"type":        "string",
					"description": "ID of the methodology to deprecate",
				},
				"reason": map[string]interface{}{
					"type":        "string",
					"description": "Why this methodology is being deprecated",
				},
			},
			"required": []string{"methodology_id", "reason"},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		id := strings.TrimSpace(strArg(args, "methodology_id"))
		reason := strings.TrimSpace(strArg(args, "reason"))
		if id == "" || reason == "" {
			return textResult("methodology_id and reason are required", true), nil
		}
		if err := db.DeprecateMethodology(id, reason); err != nil {
			return textResult(fmt.Sprintf("failed to deprecate methodology: %v", err), true), nil
		}
		return textResult(fmt.Sprintf("Methodology %s deprecated. Reason: %s", id, reason), false), nil
	})
}
