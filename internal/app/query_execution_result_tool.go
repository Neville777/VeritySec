package app

import (
	"context"
	"encoding/json"
	"strings"

	"veritysec/internal/database"
	"veritysec/internal/mcp"
)

const QueryExecutionResultToolName = "query_execution_result"

func registerQueryExecutionResultTool(mcpServer *mcp.Server, db *database.DB, evidenceRoot string) {
	store := &database.EvidenceStore{Root: evidenceRoot}
	result := func(v interface{}, isErr bool) *mcp.ToolResult {
		b, _ := json.MarshalIndent(v, "", "  ")
		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: string(b)}}, IsError: isErr}
	}
	fail := func(msg string) *mcp.ToolResult { return result(map[string]string{"error": msg}, true) }

	tool := mcp.Tool{
		Name: QueryExecutionResultToolName,
		Description: `Retrieve the result of a completed tool execution by its execution ID. Returns the execution status, the stored result (if available), and any evidence produced by that execution. Use this when you have an execution ID but cannot access the result through read_evidence.

IMPORTANT: If the execution completed but the result shows a <persisted-output> pointer or is unavailable, this tool will attempt to retrieve the actual content from evidence storage. Do NOT invent or guess what the execution output contained — only report what this tool returns.`,
		ShortDescription: "Query a tool execution result by ID",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"execution_id": map[string]interface{}{"type": "string", "description": "The tool execution ID to query."},
			},
			"required": []string{"execution_id"},
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		execID, _ := args["execution_id"].(string)
		execID = strings.TrimSpace(execID)
		if execID == "" {
			return fail("execution_id is required"), nil
		}
		if db == nil {
			return fail("database not available"), nil
		}

		// Authorization: execution must belong to this conversation.
		conversationID := ""
		if conv := mcp.MCPConversationIDFromContext(ctx); conv != "" {
			conversationID = conv
		}

		exec, err := db.GetToolExecution(execID)
		if err != nil {
			return fail("execution not found"), nil
		}
		if conversationID != "" && exec.ConversationID != conversationID {
			return fail("execution not accessible from this conversation"), nil
		}

		resp := map[string]interface{}{
			"execution_id": exec.ID,
			"tool_name":    exec.ToolName,
			"status":       exec.Status,
		}
		if exec.Error != "" {
			resp["error"] = exec.Error
		}
		if exec.EndTime != nil {
			resp["duration_ms"] = exec.Duration.Milliseconds()
		}

		// Check evidence progress state — bounded recovery.
		if progress, pErr := db.GetExecutionProgress(execID); pErr == nil {
			resp["evidence_state"] = progress.EvidenceState
			resp["recovery_attempts"] = progress.RecoveryAttempts
			if progress.BlockedReason != "" {
				resp["blocked_reason"] = progress.BlockedReason
			}
			if db.IsExecutionEvidenceBlocked(execID) {
				resp["artifact_status"] = "blocked"
				resp["blocked"] = true
				resp["message"] = "Evidence retrieval exhausted all recovery attempts. Do NOT re-execute this tool — the execution completed successfully. The evidence storage needs manual inspection."
				return result(resp, false), nil
			}
		}

		// Try to get evidence content for this execution.
		ev, evErr := db.GetEvidenceByExecutionID(execID)
		if evErr == nil && ev != nil {
			resp["evidence_id"] = ev.ID
			resp["evidence_title"] = ev.Title
			resp["evidence_size_bytes"] = ev.SizeBytes

			if database.IsTextEvidenceKind(ev.Kind) && !ev.StorageDeleted {
				data, readErr := store.Read(ev)
				if readErr == nil {
					text := string(data)
					const maxChars = 8000
					if len([]rune(text)) > maxChars {
						runes := []rune(text)
						resp["evidence_content"] = string(runes[:maxChars])
						resp["evidence_truncated"] = true
						resp["evidence_total_chars"] = len(runes)
					} else {
						resp["evidence_content"] = text
						resp["evidence_truncated"] = false
						resp["evidence_total_chars"] = len([]rune(text))
					}
					resp["artifact_status"] = "available"
					_ = db.UpsertExecutionProgress(execID, database.EvidenceStateAvailable, "")
				} else {
					resp["artifact_status"] = "retrieval_failed"
					resp["artifact_error"] = readErr.Error()
					attempts, exceeded, _ := db.RecordRecoveryAttempt(execID)
					resp["recovery_attempts"] = attempts
					if exceeded {
						resp["blocked"] = true
						resp["message"] = "Evidence retrieval has failed too many times. Do NOT re-execute this tool. The execution completed; only the evidence storage is broken."
						_ = db.UpsertExecutionProgress(execID, database.EvidenceStateRetrievalFailed, readErr.Error())
					}
				}
			} else if ev.StorageDeleted {
				resp["artifact_status"] = "purged"
				_ = db.UpsertExecutionProgress(execID, database.EvidenceStatePurged, "storage deleted by retention policy")
			} else {
				resp["artifact_status"] = "non_text"
				resp["evidence_kind"] = ev.Kind
			}
		} else {
			resp["artifact_status"] = "no_evidence"
			if exec.Status == "completed" {
				_ = db.UpsertExecutionProgress(execID, database.EvidenceStateNone, "execution completed but no evidence was stored")
			}
		}

		// If no evidence but execution has a stored result, return that.
		if ev == nil && exec.Result != nil {
			resultText := mcp.ToolResultPlainText(exec.Result)
			if resultText != "" {
				const maxChars = 8000
				runes := []rune(resultText)
				if len(runes) > maxChars {
					resp["result_content"] = string(runes[:maxChars])
					resp["result_truncated"] = true
					resp["result_total_chars"] = len(runes)
				} else {
					resp["result_content"] = resultText
					resp["result_truncated"] = false
				}
				resp["artifact_status"] = "from_execution_record"
			}
		}

		return result(resp, false), nil
	})
}
