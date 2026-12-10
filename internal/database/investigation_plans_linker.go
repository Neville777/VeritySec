package database

import (
	"fmt"
	"strings"
	"time"
)

// LinkEvidenceToStep sets the evidence_id on a dispatched step, enforcing the full
// ownership chain: investigation → conversation → tool_execution → evidence.
//
// Checks enforced:
//   - Step has been dispatched (has an execution_id).
//   - Evidence was produced by the step's own execution (tool_execution_id match).
//   - Evidence has provenance (non-empty tool_execution_id — not manually uploaded).
//   - The tool execution belongs to the investigation's conversation.
//   - Evidence has not already been set on this step (prevents substitution).
//
// Engagement-scope validation is the caller's responsibility (the handler checks it).
func (db *DB) LinkEvidenceToStep(stepID, evidenceID string) error {
	evidenceID = strings.TrimSpace(evidenceID)
	stepID = strings.TrimSpace(stepID)
	if evidenceID == "" || stepID == "" {
		return fmt.Errorf("step_id and evidence_id are required")
	}
	step, err := db.GetPlanStep(stepID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(step.ExecutionID) == "" {
		return fmt.Errorf("step %s has not been dispatched (no execution_id); cannot link evidence", stepID)
	}
	ev, err := db.GetEvidence(evidenceID)
	if err != nil {
		return fmt.Errorf("evidence %s not found: %w", evidenceID, err)
	}
	if strings.TrimSpace(ev.ToolExecutionID) == "" {
		return fmt.Errorf("evidence %s has no execution provenance and cannot be linked to a plan step", evidenceID)
	}
	if ev.ToolExecutionID != step.ExecutionID {
		return fmt.Errorf("evidence %s was produced by execution %s, not by this step's execution %s",
			evidenceID, ev.ToolExecutionID, step.ExecutionID)
	}
	// Verify the execution belongs to the investigation's conversation (ownership chain).
	inv, err := db.GetInvestigation(step.InvestigationID)
	if err != nil {
		return fmt.Errorf("could not verify investigation ownership: %w", err)
	}
	if strings.TrimSpace(inv.ConversationID) != "" {
		var execConvID string
		if scanErr := db.QueryRow(`SELECT COALESCE(conversation_id,'') FROM tool_executions WHERE id=?`,
			step.ExecutionID).Scan(&execConvID); scanErr == nil {
			if strings.TrimSpace(execConvID) != "" && execConvID != inv.ConversationID {
				return fmt.Errorf("execution %s belongs to conversation %s, not to investigation's conversation %s",
					step.ExecutionID, execConvID, inv.ConversationID)
			}
		}
	}
	// Conditional write: only update if no evidence is already set (prevents substitution).
	res, err := db.Exec(`UPDATE investigation_plan_steps SET evidence_id=?, updated_at=? WHERE id=? AND execution_id=? AND evidence_id=''`,
		evidenceID, time.Now().UTC(), stepID, step.ExecutionID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("step %s could not be updated: evidence already set or execution mismatch", stepID)
	}
	return nil
}
