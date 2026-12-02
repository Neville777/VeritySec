package database

import (
	"database/sql"
	"errors"
	"time"
)

// Execution progress states. These track the lifecycle of an execution's
// evidence availability separately from the execution's own completion status.
const (
	// EvidenceStateAvailable means evidence was successfully stored and is retrievable.
	EvidenceStateAvailable = "available"
	// EvidenceStateRetrievalFailed means the execution completed but evidence could not be read back.
	EvidenceStateRetrievalFailed = "retrieval_failed"
	// EvidenceStatePurged means evidence was deleted by the retention policy.
	EvidenceStatePurged = "purged"
	// EvidenceStateNone means no evidence was produced (e.g. the tool returned no content).
	EvidenceStateNone = "none"
	// EvidenceStateRecoveryPending means a recovery attempt is underway.
	EvidenceStateRecoveryPending = "recovery_pending"
)

// MaxEvidenceRecoveryAttempts bounds how many times the system retries artifact retrieval
// before marking the execution as permanently blocked.
const MaxEvidenceRecoveryAttempts = 3

// ExecutionProgress tracks the evidence retrieval state of a completed execution,
// separate from the execution's own status. This prevents the agent from:
//   - Re-executing a tool because it couldn't read the output (the scan completed)
//   - Fabricating results when evidence is unavailable
//   - Spinning in unbounded recovery loops
type ExecutionProgress struct {
	ExecutionID      string    `json:"execution_id"`
	EvidenceState    string    `json:"evidence_state"`
	RecoveryAttempts int       `json:"recovery_attempts"`
	LastAttemptAt    time.Time `json:"last_attempt_at,omitempty"`
	BlockedReason    string    `json:"blocked_reason,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

var ErrExecutionProgressNotFound = errors.New("execution progress not found")

// UpsertExecutionProgress creates or updates the evidence state for an execution.
func (db *DB) UpsertExecutionProgress(execID, evidenceState, blockedReason string) error {
	now := time.Now().UTC()
	_, err := db.Exec(`
		INSERT INTO execution_progress (execution_id, evidence_state, blocked_reason, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(execution_id) DO UPDATE SET
			evidence_state = excluded.evidence_state,
			blocked_reason = excluded.blocked_reason,
			updated_at = excluded.updated_at`,
		execID, evidenceState, blockedReason, now, now)
	return err
}

// RecordRecoveryAttempt increments the recovery attempt counter and updates the state.
// Returns the new attempt count and whether the maximum has been exceeded.
func (db *DB) RecordRecoveryAttempt(execID string) (attempts int, exceeded bool, err error) {
	now := time.Now().UTC()
	_, err = db.Exec(`
		UPDATE execution_progress
		SET recovery_attempts = recovery_attempts + 1,
		    evidence_state = ?,
		    last_attempt_at = ?,
		    updated_at = ?
		WHERE execution_id = ?`,
		EvidenceStateRecoveryPending, now, now, execID)
	if err != nil {
		return 0, false, err
	}
	err = db.QueryRow(`SELECT recovery_attempts FROM execution_progress WHERE execution_id = ?`, execID).Scan(&attempts)
	if err != nil {
		return 0, false, err
	}
	return attempts, attempts >= MaxEvidenceRecoveryAttempts, nil
}

// GetExecutionProgress returns the evidence progress state for an execution.
func (db *DB) GetExecutionProgress(execID string) (*ExecutionProgress, error) {
	var p ExecutionProgress
	var lastAttempt sql.NullTime
	var blocked sql.NullString
	err := db.QueryRow(`
		SELECT execution_id, evidence_state, recovery_attempts, last_attempt_at, blocked_reason, created_at, updated_at
		FROM execution_progress WHERE execution_id = ?`, execID).
		Scan(&p.ExecutionID, &p.EvidenceState, &p.RecoveryAttempts, &lastAttempt, &blocked, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrExecutionProgressNotFound
	}
	if err != nil {
		return nil, err
	}
	if lastAttempt.Valid {
		p.LastAttemptAt = lastAttempt.Time
	}
	if blocked.Valid {
		p.BlockedReason = blocked.String
	}
	return &p, nil
}

// IsExecutionEvidenceBlocked returns true if the execution has exhausted its
// recovery attempts and evidence is not available.
func (db *DB) IsExecutionEvidenceBlocked(execID string) bool {
	p, err := db.GetExecutionProgress(execID)
	if err != nil {
		return false
	}
	return p.RecoveryAttempts >= MaxEvidenceRecoveryAttempts &&
		p.EvidenceState != EvidenceStateAvailable
}

// ListBlockedExecutions returns executions whose evidence retrieval is blocked (recovery exhausted).
func (db *DB) ListBlockedExecutions(engagementID string, limit int) ([]*ExecutionProgress, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := db.Query(`
		SELECT ep.execution_id, ep.evidence_state, ep.recovery_attempts, ep.last_attempt_at,
		       ep.blocked_reason, ep.created_at, ep.updated_at
		FROM execution_progress ep
		JOIN tool_executions te ON te.id = ep.execution_id
		JOIN conversations c ON c.id = te.conversation_id
		WHERE c.engagement_id = ?
		  AND ep.recovery_attempts >= ?
		  AND ep.evidence_state != ?
		ORDER BY ep.updated_at DESC
		LIMIT ?`,
		engagementID, MaxEvidenceRecoveryAttempts, EvidenceStateAvailable, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ExecutionProgress
	for rows.Next() {
		var p ExecutionProgress
		var lastAttempt sql.NullTime
		var blocked sql.NullString
		if err := rows.Scan(&p.ExecutionID, &p.EvidenceState, &p.RecoveryAttempts, &lastAttempt, &blocked, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		if lastAttempt.Valid {
			p.LastAttemptAt = lastAttempt.Time
		}
		if blocked.Valid {
			p.BlockedReason = blocked.String
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}
