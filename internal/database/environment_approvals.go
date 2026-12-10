package database

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Approval statuses for environment-scoped tool approvals.
const (
	EnvironmentApprovalPending  = "pending"
	EnvironmentApprovalApproved = "approved"
	EnvironmentApprovalDenied   = "denied"
)

var (
	ErrEnvironmentApprovalNotFound = errors.New("environment approval not found")
	ErrEnvironmentApprovalDecided  = errors.New("environment approval already decided")
)

// EnvironmentApproval is a request for a person to authorize one exact tool
// call in an environment. The call is identified by tool name and a hash of
// its arguments, so a decision authorizes that call and nothing broader.
type EnvironmentApproval struct {
	ID             string     `json:"id"`
	EnvironmentID  string     `json:"environment_id"`
	ConversationID string     `json:"conversation_id"`
	ToolName       string     `json:"tool_name"`
	ArgumentsHash  string     `json:"arguments_hash"`
	Status         string     `json:"status"`
	RequestedAt    time.Time  `json:"requested_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
	DecidedBy      string     `json:"decided_by,omitempty"`
	DecisionReason string     `json:"decision_reason,omitempty"`
	UsedAt         *time.Time `json:"used_at,omitempty"`
}

const environmentApprovalCols = `id, environment_id, conversation_id, tool_name, arguments_hash, status,
	requested_at, expires_at, decided_at, decided_by, decision_reason, used_at`

func scanEnvironmentApproval(r rowScanner) (*EnvironmentApproval, error) {
	var a EnvironmentApproval
	var req, exp string
	var dec, used sql.NullString
	if err := r.Scan(&a.ID, &a.EnvironmentID, &a.ConversationID, &a.ToolName, &a.ArgumentsHash, &a.Status,
		&req, &exp, &dec, &a.DecidedBy, &a.DecisionReason, &used); err != nil {
		return nil, err
	}
	a.RequestedAt, _ = ParseRFC3339Time(req)
	a.ExpiresAt, _ = ParseRFC3339Time(exp)
	if dec.Valid {
		t, _ := ParseRFC3339Time(dec.String)
		a.DecidedAt = &t
	}
	if used.Valid {
		t, _ := ParseRFC3339Time(used.String)
		a.UsedAt = &t
	}
	return &a, nil
}

// RequestEnvironmentApproval returns the existing pending, unexpired request
// for the same environment, tool and arguments, or creates one. The same call
// retried while a request is pending does not create duplicate rows.
func (db *DB) RequestEnvironmentApproval(environmentID, conversationID, tool, argsHash string, now time.Time, ttl time.Duration) (*EnvironmentApproval, bool, error) {
	environmentID = strings.TrimSpace(environmentID)
	tool = strings.TrimSpace(tool)
	if environmentID == "" || tool == "" {
		return nil, false, errors.New("environment_id and tool_name are required")
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	row := db.QueryRow(`SELECT `+environmentApprovalCols+` FROM environment_approvals
		WHERE environment_id=? AND tool_name=? AND arguments_hash=? AND status='pending'
		AND strftime('%s', expires_at) > strftime('%s', ?) ORDER BY requested_at DESC LIMIT 1`,
		environmentID, tool, argsHash, formatSQLiteUTC(now))
	if a, err := scanEnvironmentApproval(row); err == nil {
		return a, false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}
	a := &EnvironmentApproval{ID: uuid.NewString(), EnvironmentID: environmentID, ConversationID: strings.TrimSpace(conversationID),
		ToolName: tool, ArgumentsHash: argsHash, Status: EnvironmentApprovalPending,
		RequestedAt: now.UTC(), ExpiresAt: now.Add(ttl).UTC()}
	if _, err := db.Exec(`INSERT INTO environment_approvals
		(id, environment_id, conversation_id, tool_name, arguments_hash, status, requested_at, expires_at)
		VALUES (?,?,?,?,?, 'pending', ?, ?)`,
		a.ID, a.EnvironmentID, a.ConversationID, a.ToolName, a.ArgumentsHash,
		formatSQLiteUTC(a.RequestedAt), formatSQLiteUTC(a.ExpiresAt)); err != nil {
		return nil, false, err
	}
	return a, true, nil
}

// ConsumeEnvironmentApproval atomically marks one matching approved, unexpired,
// unused request as used and reports whether one was found.
func (db *DB) ConsumeEnvironmentApproval(environmentID, tool, argsHash string, now time.Time) (bool, error) {
	ts := formatSQLiteUTC(now)
	res, err := db.Exec(`UPDATE environment_approvals SET used_at=? WHERE id = (
		SELECT id FROM environment_approvals WHERE environment_id=? AND tool_name=? AND arguments_hash=?
		AND status='approved' AND used_at IS NULL AND strftime('%s', expires_at) > strftime('%s', ?)
		ORDER BY decided_at LIMIT 1) AND used_at IS NULL`, ts, environmentID, tool, argsHash, ts)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// GetEnvironmentApproval loads one request.
func (db *DB) GetEnvironmentApproval(id string) (*EnvironmentApproval, error) {
	a, err := scanEnvironmentApproval(db.QueryRow(`SELECT `+environmentApprovalCols+` FROM environment_approvals WHERE id=?`, strings.TrimSpace(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnvironmentApprovalNotFound
	}
	return a, err
}

// DecideEnvironmentApproval records a person's decision on a pending request.
// Approval restarts the validity window; a pending request past expiry becomes
// denied rather than silently usable.
func (db *DB) DecideEnvironmentApproval(id string, approve bool, by, reason string, now time.Time, ttl time.Duration) (*EnvironmentApproval, error) {
	a, err := db.GetEnvironmentApproval(id)
	if err != nil {
		return nil, err
	}
	if a.Status != EnvironmentApprovalPending {
		return nil, ErrEnvironmentApprovalDecided
	}
	if !now.Before(a.ExpiresAt) {
		_, _ = db.Exec(`UPDATE environment_approvals SET status='denied', decision_reason='expired' WHERE id=? AND status='pending'`, a.ID)
		return nil, ErrEnvironmentApprovalDecided
	}
	status := EnvironmentApprovalDenied
	exp := a.ExpiresAt
	if approve {
		if ttl <= 0 {
			ttl = 30 * time.Minute
		}
		status, exp = EnvironmentApprovalApproved, now.Add(ttl)
	}
	res, err := db.Exec(`UPDATE environment_approvals SET status=?, decided_at=?, decided_by=?, decision_reason=?, expires_at=?
		WHERE id=? AND status='pending'`, status, formatSQLiteUTC(now), strings.TrimSpace(by), strings.TrimSpace(reason), formatSQLiteUTC(exp), a.ID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrEnvironmentApprovalDecided
	}
	return db.GetEnvironmentApproval(a.ID)
}

// ListEnvironmentApprovals lists an environment's requests, pending first.
func (db *DB) ListEnvironmentApprovals(environmentID, status string, limit int) ([]*EnvironmentApproval, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT ` + environmentApprovalCols + ` FROM environment_approvals WHERE environment_id=?`
	args := []interface{}{environmentID}
	if s := strings.ToLower(strings.TrimSpace(status)); s != "" {
		query += ` AND status=?`
		args = append(args, s)
	}
	query += ` ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, requested_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*EnvironmentApproval{}
	for rows.Next() {
		a, err := scanEnvironmentApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// EnvironmentRunningExecutions counts executions currently marked running in
// the environment. It backs the max_concurrent_executions policy.
func (db *DB) EnvironmentRunningExecutions(environmentID string) int {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return 0
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM tool_executions WHERE environment_id=? AND status='running'`, environmentID).Scan(&n); err != nil {
		return 0
	}
	return n
}
