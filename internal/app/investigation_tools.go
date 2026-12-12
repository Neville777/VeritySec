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

var investigationCompletionHook func(conversationID string)

// SetInvestigationCompletionHook installs the platform action that stops the agent when every
// required checklist item is terminal.
func SetInvestigationCompletionHook(fn func(conversationID string)) {
	investigationCompletionHook = fn
}

func registerInvestigationTools(mcpServer *mcp.Server, db *database.DB) {
	if mcpServer == nil || db == nil {
		return
	}
	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolInvestigationCheck,
		Description:      "Record the terminal result of one investigation checklist item. status must be pass, fail, inconclusive or not_tested. pass requires evidence (execution ID and/or artifact/evidence reference). Unfinished checks remain pending and make the investigation incomplete.",
		ShortDescription: "Record an investigation checklist result",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"check_id": map[string]interface{}{"type": "string", "description": "Checklist ID from the injected investigation block."},
				"status":   map[string]interface{}{"type": "string", "enum": []string{"pass", "fail", "inconclusive", "not_tested"}},
				"evidence": map[string]interface{}{"type": "string", "description": "Exact evidence: tool_execution_id, evidence/artifact reference, API method/path/status, or source file/line."},
				"notes":    map[string]interface{}{"type": "string", "description": "Short interpretation."},
			},
			"required": []string{"check_id", "status"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		convID := conversationIDFromToolCtx(ctx)
		inv, err := db.ActiveInvestigationForConversation(convID)
		if err != nil || inv == nil {
			return textResult("No active investigation is attached to this conversation (it may already be concluded).", true), nil
		}
		checkID := strings.TrimSpace(strArg(args, "check_id"))
		status := strings.TrimSpace(strArg(args, "status"))
		evidence := strings.TrimSpace(strArg(args, "evidence"))
		if status == database.CheckStatusPass && evidence == "" {
			return textResult("pass requires evidence; record the execution/artifact/source reference or use inconclusive.", true), nil
		}
		if status == database.CheckStatusPass && db.EvidenceCitesOnlyDelegation(convID, evidence) {
			return textResult("pass cannot rest on a delegate's contribution: it is an unverified claim. Cite a stored tool execution or evidence id that shows it, or use inconclusive.", true), nil
		}
		if _, err := db.SetInvestigationCheck(inv.ID, checkID, status, evidence, strArg(args, "notes")); err != nil {
			return textResult("Failed to record checklist result: "+err.Error(), true), nil
		}
		checklist := formatInvestigationChecklist(db, inv.ID)
		if ready, rerr := db.InvestigationReadyToComplete(inv.ID); rerr == nil && ready {
			final, _ := db.GetInvestigation(inv.ID)
			state := ""
			if final != nil {
				state = " Final status: " + final.Status + "."
				if final.Evaluation != "" {
					state += " " + final.Evaluation + "."
				}
			}
			checklist = formatInvestigationChecklist(db, inv.ID)
			checklist += "\n\nAll required checks are terminal; the investigation has been concluded." + state + " Do not start new tool work."
			if investigationCompletionHook != nil {
				go func() {
					time.Sleep(400 * time.Millisecond)
					investigationCompletionHook(convID)
				}()
			}
		}
		return textResult(checklist, false), nil
	})

	mcpServer.RegisterTool(mcp.Tool{
		Name:             builtin.ToolInvestigationStatus,
		Description:      "Show the current investigation checklist and which items still need a terminal result.",
		ShortDescription: "Show investigation checklist status",
		InputSchema:      map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		convID := conversationIDFromToolCtx(ctx)
		inv, err := db.ActiveInvestigationForConversation(convID)
		if err != nil || inv == nil {
			return textResult("No active investigation is attached to this conversation.", true), nil
		}
		return textResult(formatInvestigationChecklist(db, inv.ID), false), nil
	})
}

func formatInvestigationChecklist(db *database.DB, investigationID string) string {
	inv, err := db.GetInvestigation(investigationID)
	if err != nil {
		return "Investigation not found."
	}
	checks, err := db.ListInvestigationChecks(investigationID)
	if err != nil {
		return "Failed to load checklist: " + err.Error()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Investigation %s (%s): %s\n", inv.CaseID, inv.Status, inv.Title)
	for _, c := range checks {
		required := ""
		if c.Required {
			required = " required"
		}
		fmt.Fprintf(&b, "- %s [%s%s]: %s", c.CheckID, c.Status, required, c.Question)
		if c.Evidence != "" {
			b.WriteString(" | evidence: " + c.Evidence)
		}
		b.WriteString("\n")
	}
	return strings.TrimSpace(b.String())
}
