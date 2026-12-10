package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Plan step status values.
const (
	PlanStepStatusPending   = "pending"
	PlanStepStatusApproved  = "approved"
	PlanStepStatusRunning   = "running"
	PlanStepStatusCompleted = "completed"
	PlanStepStatusFailed    = "failed"
	PlanStepStatusSkipped   = "skipped"
	PlanStepStatusRejected  = "rejected" // failed validation, never dispatched
)

// Plan status values.
const (
	PlanStatusActive    = "active"
	PlanStatusCompleted = "completed"
	PlanStatusAborted   = "aborted"
)

var ErrPlanNotFound = errors.New("investigation plan not found")
var ErrPlanStepNotFound = errors.New("investigation plan step not found")

// InvestigationPlan is the canonical current plan for an investigation.
// Multiple plan versions may exist (one per replan); only one is active.
type InvestigationPlan struct {
	ID              string    `json:"id"`
	InvestigationID string    `json:"investigation_id"`
	Version         int       `json:"version"`
	Objective       string    `json:"objective"`
	Reason          string    `json:"reason,omitempty"`
	Status          string    `json:"status"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// InvestigationPlanStep is one step within a plan.
type InvestigationPlanStep struct {
	ID              string    `json:"id"`
	PlanID          string    `json:"plan_id"`
	InvestigationID string    `json:"investigation_id"`
	StepKey         string    `json:"step_key"` // planner-assigned ID, stable across replans
	Title           string    `json:"title"`
	Agent           string    `json:"agent,omitempty"`
	Tool            string    `json:"tool,omitempty"`
	Priority        int       `json:"priority"`
	Status          string    `json:"status"`
	RequestID       string    `json:"request_id,omitempty"`  // assigned before dispatch; stable across retries
	ExecutionID     string    `json:"execution_id,omitempty"` // linked tool_execution when dispatched
	EvidenceID      string    `json:"evidence_id,omitempty"`  // linked evidence when completed
	RejectionReason string    `json:"rejection_reason,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (db *DB) initInvestigationPlans() error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS investigation_plans (
		id TEXT PRIMARY KEY,
		investigation_id TEXT NOT NULL,
		version INTEGER NOT NULL DEFAULT 1,
		objective TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'active',
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL
	)`)
	if err != nil {
		return err
	}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS investigation_plan_steps (
		id TEXT PRIMARY KEY,
		plan_id TEXT NOT NULL,
		investigation_id TEXT NOT NULL,
		step_key TEXT NOT NULL,
		title TEXT NOT NULL,
		agent TEXT NOT NULL DEFAULT '',
		tool TEXT NOT NULL DEFAULT '',
		priority INTEGER NOT NULL DEFAULT 0,
		status TEXT NOT NULL DEFAULT 'pending',
		request_id TEXT NOT NULL DEFAULT '',
		execution_id TEXT NOT NULL DEFAULT '',
		evidence_id TEXT NOT NULL DEFAULT '',
		rejection_reason TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL,
		UNIQUE(plan_id, step_key)
	)`)
	return err
}

// UpsertInvestigationPlan persists a new plan version for an investigation.
// Any previous active plan is marked aborted before the new one is created.
func (db *DB) UpsertInvestigationPlan(investigationID, objective, reason string, steps []InvestigationPlanStep) (*InvestigationPlan, error) {
	investigationID = strings.TrimSpace(investigationID)
	if investigationID == "" {
		return nil, errors.New("investigation_id is required")
	}
	if len(steps) == 0 {
		return nil, errors.New("plan must have at least one step")
	}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Abort any current active plan.
	if _, err := tx.Exec(`UPDATE investigation_plans SET status=?, updated_at=? WHERE investigation_id=? AND status=?`,
		PlanStatusAborted, time.Now().UTC(), investigationID, PlanStatusActive); err != nil {
		return nil, err
	}

	// Determine next version number.
	var version int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(version),0)+1 FROM investigation_plans WHERE investigation_id=?`, investigationID).Scan(&version); err != nil {
		return nil, err
	}

	plan := &InvestigationPlan{
		ID:              uuid.NewString(),
		InvestigationID: investigationID,
		Version:         version,
		Objective:       strings.TrimSpace(objective),
		Reason:          strings.TrimSpace(reason),
		Status:          PlanStatusActive,
		CreatedAt:       time.Now().UTC(),
		UpdatedAt:       time.Now().UTC(),
	}
	if _, err := tx.Exec(`INSERT INTO investigation_plans (id, investigation_id, version, objective, reason, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)`,
		plan.ID, plan.InvestigationID, plan.Version, plan.Objective, plan.Reason, plan.Status, plan.CreatedAt, plan.UpdatedAt); err != nil {
		return nil, err
	}

	for _, s := range steps {
		if _, err := tx.Exec(`INSERT INTO investigation_plan_steps (id, plan_id, investigation_id, step_key, title, agent, tool, priority, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			uuid.NewString(), plan.ID, investigationID, s.StepKey, s.Title, s.Agent, s.Tool, s.Priority, PlanStepStatusPending, time.Now().UTC(), time.Now().UTC()); err != nil {
			return nil, fmt.Errorf("insert step %q: %w", s.StepKey, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return plan, nil
}

// ActivePlan returns the current active plan for an investigation, or nil if none exists.
func (db *DB) ActivePlan(investigationID string) (*InvestigationPlan, error) {
	var p InvestigationPlan
	var created, updated string
	err := db.QueryRow(`SELECT id, investigation_id, version, objective, reason, status, created_at, updated_at FROM investigation_plans WHERE investigation_id=? AND status=? ORDER BY version DESC LIMIT 1`,
		strings.TrimSpace(investigationID), PlanStatusActive).
		Scan(&p.ID, &p.InvestigationID, &p.Version, &p.Objective, &p.Reason, &p.Status, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return &p, nil
}

// ListPlanSteps returns all steps for a plan in priority order.
func (db *DB) ListPlanSteps(planID string) ([]*InvestigationPlanStep, error) {
	rows, err := db.Query(`SELECT id, plan_id, investigation_id, step_key, title, agent, tool, priority, status, request_id, execution_id, evidence_id, rejection_reason, created_at, updated_at FROM investigation_plan_steps WHERE plan_id=? ORDER BY priority DESC, created_at`,
		strings.TrimSpace(planID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*InvestigationPlanStep
	for rows.Next() {
		var s InvestigationPlanStep
		if err := rows.Scan(&s.ID, &s.PlanID, &s.InvestigationID, &s.StepKey, &s.Title, &s.Agent, &s.Tool, &s.Priority, &s.Status, &s.RequestID, &s.ExecutionID, &s.EvidenceID, &s.RejectionReason, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, &s)
	}
	return out, rows.Err()
}

// GetPlanStep returns one step by ID.
func (db *DB) GetPlanStep(stepID string) (*InvestigationPlanStep, error) {
	var s InvestigationPlanStep
	err := db.QueryRow(`SELECT id, plan_id, investigation_id, step_key, title, agent, tool, priority, status, request_id, execution_id, evidence_id, rejection_reason, created_at, updated_at FROM investigation_plan_steps WHERE id=?`,
		strings.TrimSpace(stepID)).
		Scan(&s.ID, &s.PlanID, &s.InvestigationID, &s.StepKey, &s.Title, &s.Agent, &s.Tool, &s.Priority, &s.Status, &s.RequestID, &s.ExecutionID, &s.EvidenceID, &s.RejectionReason, &s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPlanStepNotFound
	}
	return &s, err
}

// ClaimPlanStepForDispatch atomically assigns a stable request_id to a step and
// transitions it to running. It returns (step, true, nil) on success. If the step
// already has a request_id — meaning a previous dispatch attempt started — it returns
// (step, false, nil) so the caller can reconcile rather than re-dispatch.
func (db *DB) ClaimPlanStepForDispatch(stepID, requestID string) (*InvestigationPlanStep, bool, error) {
	tx, err := db.Begin()
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()

	var s InvestigationPlanStep
	err = tx.QueryRow(`SELECT id, plan_id, investigation_id, step_key, title, agent, tool, priority, status, request_id, execution_id, evidence_id, rejection_reason, created_at, updated_at FROM investigation_plan_steps WHERE id=?`,
		strings.TrimSpace(stepID)).
		Scan(&s.ID, &s.PlanID, &s.InvestigationID, &s.StepKey, &s.Title, &s.Agent, &s.Tool, &s.Priority, &s.Status, &s.RequestID, &s.ExecutionID, &s.EvidenceID, &s.RejectionReason, &s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, ErrPlanStepNotFound
	}
	if err != nil {
		return nil, false, err
	}
	// Already claimed — return false so the caller can reconcile.
	if strings.TrimSpace(s.RequestID) != "" {
		return &s, false, nil
	}
	if _, err := tx.Exec(`UPDATE investigation_plan_steps SET status=?, request_id=?, updated_at=? WHERE id=? AND request_id=''`,
		PlanStepStatusRunning, strings.TrimSpace(requestID), time.Now().UTC(), stepID); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	s.Status = PlanStepStatusRunning
	s.RequestID = requestID
	return &s, true, nil
}

// AdvancePlanStep transitions a step's status and optionally links an execution or evidence record.
// fromStatuses restricts which current statuses are valid for this transition. When empty, any
// status is accepted (for backward compatibility). Using fromStatuses prevents concurrent
// reconcilers from moving a step backwards or completing it twice with conflicting execution IDs.
func (db *DB) AdvancePlanStep(stepID, status, executionID, evidenceID, rejectionReason string, fromStatuses ...string) error {
	switch status {
	case PlanStepStatusApproved, PlanStepStatusRunning, PlanStepStatusCompleted,
		PlanStepStatusFailed, PlanStepStatusSkipped, PlanStepStatusRejected:
	default:
		return fmt.Errorf("invalid step status %q", status)
	}
	query := `UPDATE investigation_plan_steps SET status=?,
		execution_id=CASE WHEN ?!='' THEN ? ELSE execution_id END,
		evidence_id=CASE WHEN ?!='' THEN ? ELSE evidence_id END,
		rejection_reason=CASE WHEN ?!='' THEN ? ELSE rejection_reason END,
		updated_at=? WHERE id=?`
	args := []interface{}{
		status,
		executionID, executionID,
		evidenceID, evidenceID,
		rejectionReason, rejectionReason,
		time.Now().UTC(), stepID,
	}
	if len(fromStatuses) > 0 {
		placeholders := make([]string, len(fromStatuses))
		for i, s := range fromStatuses {
			placeholders[i] = "?"
			args = append(args, s)
		}
		query = `UPDATE investigation_plan_steps SET status=?,
		execution_id=CASE WHEN ?!='' THEN ? ELSE execution_id END,
		evidence_id=CASE WHEN ?!='' THEN ? ELSE evidence_id END,
		rejection_reason=CASE WHEN ?!='' THEN ? ELSE rejection_reason END,
		updated_at=? WHERE id=? AND status IN (` + strings.Join(placeholders, ",") + `)`
	}
	res, err := db.Exec(query, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrPlanStepNotFound
	}
	return nil
}

// PlanSummaryJSON returns a compact JSON representation of the active plan and its steps,
// suitable for embedding in investigation events.
func (db *DB) PlanSummaryJSON(planID string) string {
	steps, _ := db.ListPlanSteps(planID)
	type summary struct {
		PlanID  string `json:"plan_id"`
		Version int    `json:"version,omitempty"`
		Steps   int    `json:"step_count"`
		Pending int    `json:"pending"`
	}
	var pending int
	for _, s := range steps {
		if s.Status == PlanStepStatusPending || s.Status == PlanStepStatusApproved {
			pending++
		}
	}
	b, _ := json.Marshal(summary{PlanID: planID, Steps: len(steps), Pending: pending})
	return string(b)
}

// GetPlanStepByExecutionID returns the running plan step that owns a given execution ID.
// Used by the execution-completion callback to reconcile a step immediately when its
// tool execution finishes, without waiting for the next startup or manual reconcile.
func (db *DB) GetPlanStepByExecutionID(executionID string) (*InvestigationPlanStep, error) {
	var s InvestigationPlanStep
	err := db.QueryRow(`SELECT id, plan_id, investigation_id, step_key, title, agent, tool, priority, status, request_id, execution_id, evidence_id, rejection_reason, created_at, updated_at FROM investigation_plan_steps WHERE execution_id=? AND status=?`,
		strings.TrimSpace(executionID), PlanStepStatusRunning).
		Scan(&s.ID, &s.PlanID, &s.InvestigationID, &s.StepKey, &s.Title, &s.Agent, &s.Tool, &s.Priority, &s.Status, &s.RequestID, &s.ExecutionID, &s.EvidenceID, &s.RejectionReason, &s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil // no step owns this execution — not an error
	}
	return &s, err
}
// ReconcileRunningSteps finds steps that are still marked running but whose tool
// execution has finished. It transitions them to completed (with evidence if available)
// or failed, and returns the number of steps reconciled.
// This is the crash-recovery path: if the server restarted between dispatch and
// status update, running steps are left dangling. Reconcile corrects them.
// Transitions are guarded so a step can only move from running → completed/failed,
// preventing concurrent reconcilers from overwriting each other or moving steps backwards.
func (db *DB) ReconcileRunningSteps(investigationID string) (int, error) {
	rows, err := db.Query(`SELECT id, execution_id FROM investigation_plan_steps WHERE investigation_id=? AND status=? AND execution_id!=''`,
		strings.TrimSpace(investigationID), PlanStepStatusRunning)
	if err != nil {
		return 0, err
	}
	var stale []struct{ id, execID string }
	for rows.Next() {
		var s struct{ id, execID string }
		if err := rows.Scan(&s.id, &s.execID); err != nil {
			rows.Close()
			return 0, err
		}
		stale = append(stale, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	reconciled := 0
	for _, s := range stale {
		// Look up the execution record.
		var execStatus string
		err := db.QueryRow(`SELECT COALESCE(status,'') FROM tool_executions WHERE id=?`, s.execID).Scan(&execStatus)
		if err != nil {
			continue // execution not found — leave running, do not guess
		}
		switch execStatus {
		case "completed":
			// Try to link evidence if the execution produced any.
			ev, evErr := db.GetEvidenceByExecutionID(s.execID)
			evidenceID := ""
			if evErr == nil && ev != nil {
				evidenceID = ev.ID
			}
			// Guard: only advance from running — prevents double-completion with conflicting IDs.
			if advErr := db.AdvancePlanStep(s.id, PlanStepStatusCompleted, s.execID, evidenceID, "",
				PlanStepStatusRunning); advErr == nil {
				reconciled++
			}
		case "failed", "blocked", "cancelled", "hard_timeout", "orphaned":
			if advErr := db.AdvancePlanStep(s.id, PlanStepStatusFailed, s.execID, "",
				"execution ended with status: "+execStatus, PlanStepStatusRunning); advErr == nil {
				reconciled++
			}
		case "queued", "running":
			// Still active — leave as-is. Do not guess at completion.
		default:
			// Unknown or empty status — do not transition. Leave running so a human can inspect.
		}
	}
	return reconciled, nil
}

// ListInvestigationIDsWithRunningSteps returns IDs of investigations that have
// at least one plan step in running status. Used by startup reconciliation to
// find investigations that need recovery after a crash.
func (db *DB) ListInvestigationIDsWithRunningSteps() ([]string, error) {
	rows, err := db.Query(`SELECT DISTINCT investigation_id FROM investigation_plan_steps WHERE status=? AND execution_id!=''`,
		PlanStepStatusRunning)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ReconcileOrphanedClaims finds steps that were claimed (request_id set, status=running)
// but have no execution_id — meaning the application crashed between marking the step
// running and actually dispatching the tool. These cannot be recovered by execution
// reconciliation. They are reset to pending so they can be re-dispatched.
// A step is only reset if it has been in running state without an execution_id for
// longer than the given staleAfterSeconds threshold (default 60s).
func (db *DB) ReconcileOrphanedClaims(investigationID string, staleAfterSeconds int) (int, error) {
	if staleAfterSeconds <= 0 {
		staleAfterSeconds = 60
	}
	rows, err := db.Query(`SELECT id FROM investigation_plan_steps WHERE investigation_id=? AND status=? AND execution_id='' AND request_id!='' AND updated_at < datetime('now', ? || ' seconds')`,
		strings.TrimSpace(investigationID), PlanStepStatusRunning, fmt.Sprintf("-%d", staleAfterSeconds))
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	reset := 0
	for _, id := range ids {
		// Reset to pending with cleared request_id so it can be re-dispatched.
		res, err := db.Exec(`UPDATE investigation_plan_steps SET status=?, request_id='', updated_at=? WHERE id=? AND status=? AND execution_id=''`,
			PlanStepStatusPending, time.Now().UTC(), id, PlanStepStatusRunning)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				reset++
			}
		}
	}
	return reset, nil
}
