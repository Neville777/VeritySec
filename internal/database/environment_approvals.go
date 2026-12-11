package database

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Approval statuses for environment-scoped tool approvals.
const (
	EnvironmentApprovalPending  = "pending"
	EnvironmentApprovalApproved = "approved"
	EnvironmentApprovalDenied   = "denied"
	EnvironmentApprovalInvalid  = "invalidated"
	environmentApprovalTTL      = 30 * time.Minute
)

var (
	ErrEnvironmentApprovalNotFound = errors.New("environment approval not found")
	ErrEnvironmentApprovalDecided  = errors.New("environment approval already decided")
)

// EnvironmentApproval is a request for a person to authorize one exact tool
// call in an environment. The request key binds environment, conversation,
// requester, tool, canonical argument hash, policy version and capability
// version, so a decision cannot be replayed against a changed request.
type EnvironmentApproval struct {
	ID                string     `json:"id"`
	EnvironmentID     string     `json:"environment_id"`
	ConversationID    string     `json:"conversation_id"`
	RequestedBy       string     `json:"requested_by"`
	ToolName          string     `json:"tool_name"`
	ArgumentsHash     string     `json:"arguments_hash"`
	PolicyVersion     int        `json:"policy_version"`
	CapabilityVersion int        `json:"capability_version"`
	EgressVersion     int        `json:"egress_version"`
	RequestKey        string     `json:"request_key"`
	Status            string     `json:"status"`
	RequestedAt       time.Time  `json:"requested_at"`
	ExpiresAt         time.Time  `json:"expires_at"`
	DecidedAt         *time.Time `json:"decided_at,omitempty"`
	DecidedBy         string     `json:"decided_by,omitempty"`
	DecisionReason    string     `json:"decision_reason,omitempty"`
	UsedAt            *time.Time `json:"used_at,omitempty"`
	UsedByExecutionID string     `json:"used_by_execution_id,omitempty"`
}

const environmentApprovalCols = `id, environment_id, conversation_id, requested_by, tool_name, arguments_hash,
	policy_version, capability_version, request_key, status, requested_at, expires_at, decided_at, decided_by,
	decision_reason, used_at, used_by_execution_id, egress_version`

func scanEnvironmentApproval(r rowScanner) (*EnvironmentApproval, error) {
	var a EnvironmentApproval
	var req, exp string
	var dec, used sql.NullString
	if err := r.Scan(&a.ID, &a.EnvironmentID, &a.ConversationID, &a.RequestedBy, &a.ToolName, &a.ArgumentsHash,
		&a.PolicyVersion, &a.CapabilityVersion, &a.RequestKey, &a.Status, &req, &exp, &dec, &a.DecidedBy,
		&a.DecisionReason, &used, &a.UsedByExecutionID, &a.EgressVersion); err != nil {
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

func environmentApprovalRequestKey(environmentID, conversationID, requestedBy, tool, argsHash string, policyVersion, capabilityVersion, egressVersion int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00%d\x00%d",
		environmentID, conversationID, requestedBy, tool, argsHash, policyVersion, capabilityVersion, egressVersion)))
	return hex.EncodeToString(sum[:])
}

// EnvironmentCapabilityVersion returns the current per-environment capability
// version, or 0 when no override exists.
func (db *DB) EnvironmentCapabilityVersion(environmentID, toolName string) int {
	var v int
	if err := db.QueryRow(`SELECT COALESCE(version,0) FROM environment_capabilities WHERE environment_id=? AND tool_name=?`,
		strings.TrimSpace(environmentID), strings.TrimSpace(toolName)).Scan(&v); err != nil {
		return 0
	}
	return v
}

// RequestEnvironmentApproval returns the existing pending, unexpired request
// for the same bound request, or creates one. A retry with identical request
// context does not duplicate rows.
func (db *DB) RequestEnvironmentApproval(environmentID, conversationID, requestedBy, tool, argsHash string, policyVersion, capabilityVersion, egressVersion int, now time.Time, ttl time.Duration) (*EnvironmentApproval, bool, error) {
	environmentID = strings.TrimSpace(environmentID)
	tool = strings.TrimSpace(tool)
	key := environmentApprovalRequestKey(environmentID, strings.TrimSpace(conversationID), strings.TrimSpace(requestedBy), tool, argsHash, policyVersion, capabilityVersion, egressVersion)
	if environmentID == "" || tool == "" {
		return nil, false, errors.New("environment_id and tool_name are required")
	}
	if ttl <= 0 {
		ttl = environmentApprovalTTL
	}
	db.auditMu.Lock()
	row := db.QueryRow(`SELECT `+environmentApprovalCols+` FROM environment_approvals
		WHERE environment_id=? AND request_key=? AND status='pending'
		AND strftime('%s', expires_at) > strftime('%s', ?) ORDER BY requested_at DESC LIMIT 1`,
		environmentID, key, formatSQLiteUTC(now))
	if a, err := scanEnvironmentApproval(row); err == nil {
		db.auditMu.Unlock()
		return a, false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		db.auditMu.Unlock()
		return nil, false, err
	}
	// A request with a changed context supersedes older decisions for the same
	// call; they must not remain usable.
	superseded, _ := db.Exec(`UPDATE environment_approvals SET status='invalidated', decision_reason='superseded by a newer request'
		WHERE environment_id=? AND conversation_id=? AND tool_name=? AND status IN ('pending','approved')
		AND used_at IS NULL AND request_key<>?`, environmentID, strings.TrimSpace(conversationID), tool, key)
	a := &EnvironmentApproval{ID: uuid.NewString(), EnvironmentID: environmentID, ConversationID: strings.TrimSpace(conversationID),
		RequestedBy: strings.TrimSpace(requestedBy), ToolName: tool, ArgumentsHash: argsHash,
		PolicyVersion: policyVersion, CapabilityVersion: capabilityVersion, EgressVersion: egressVersion, RequestKey: key,
		Status: EnvironmentApprovalPending, RequestedAt: now.UTC(), ExpiresAt: now.Add(ttl).UTC()}
	if _, err := db.Exec(`INSERT INTO environment_approvals
		(id, environment_id, conversation_id, requested_by, tool_name, arguments_hash, policy_version, capability_version, request_key, status, requested_at, expires_at, egress_version)
		VALUES (?,?,?,?,?,?,?,?,?, 'pending', ?, ?, ?)`,
		a.ID, a.EnvironmentID, a.ConversationID, a.RequestedBy, a.ToolName, a.ArgumentsHash,
		a.PolicyVersion, a.CapabilityVersion, a.RequestKey,
		formatSQLiteUTC(a.RequestedAt), formatSQLiteUTC(a.ExpiresAt), a.EgressVersion); err != nil {
		db.auditMu.Unlock()
		return nil, false, err
	}
	db.auditMu.Unlock()
	if n, _ := superseded.RowsAffected(); n > 0 {
		detail, _ := json.Marshal(map[string]interface{}{
			"count": n, "tool": tool, "egress_version": egressVersion, "policy_version": policyVersion, "capability_version": capabilityVersion,
		})
		_ = db.AppendEnvironmentAudit(environmentID, strings.TrimSpace(requestedBy), "approval.invalidated", tool, string(detail))
	}
	return a, true, nil
}

// ConsumeEnvironmentApproval atomically uses one approved, unexpired, unused
// request that matches the full request key. Approvals for a different request
// context are invalidated. Each approval authorizes exactly one execution.
func (db *DB) ConsumeEnvironmentApproval(environmentID, conversationID, requestedBy, tool, argsHash string, policyVersion, capabilityVersion, egressVersion int, executionID string, now time.Time) (bool, *EnvironmentApproval, error) {
	environmentID = strings.TrimSpace(environmentID)
	tool = strings.TrimSpace(tool)
	key := environmentApprovalRequestKey(environmentID, strings.TrimSpace(conversationID), strings.TrimSpace(requestedBy), tool, argsHash, policyVersion, capabilityVersion, egressVersion)
	db.auditMu.Lock()
	defer db.auditMu.Unlock()
	ts := formatSQLiteUTC(now)
	var id string
	err := db.QueryRow(`SELECT id FROM environment_approvals WHERE environment_id=? AND request_key=?
		AND status='approved' AND used_at IS NULL AND strftime('%s', expires_at) > strftime('%s', ?)
		ORDER BY decided_at LIMIT 1`, environmentID, key, ts).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		// A different request context cannot replay an approval; the caller
		// records a fresh request for its own context.
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	res, err := db.Exec(`UPDATE environment_approvals SET used_at=?, used_by_execution_id=? WHERE id=? AND used_at IS NULL`, ts, strings.TrimSpace(executionID), id)
	if err != nil {
		return false, nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return false, nil, nil
	}
	a, err := db.GetEnvironmentApproval(id)
	return err == nil, a, err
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
			ttl = environmentApprovalTTL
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

// ApproveForTest is a convenience wrapper used by tests and internal flows.
func (db *DB) ApproveForTest(id, by string) error {
	_, err := db.DecideEnvironmentApproval(id, true, by, "", time.Now().UTC(), environmentApprovalTTL)
	return err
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

// invalidateEnvironmentApprovals revokes pending and approved-but-unused
// approvals so a decision cannot survive a capability or membership change.
// Empty toolName or requestedBy means "any".
func (db *DB) invalidateEnvironmentApprovals(environmentID, toolName, requestedBy, reason, actor string) (int, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return 0, errors.New("environment_id is required")
	}
	query := `UPDATE environment_approvals SET status='invalidated', decision_reason=?
		WHERE environment_id=? AND status IN ('pending','approved') AND used_at IS NULL`
	args := []interface{}{strings.TrimSpace(reason), environmentID}
	if tool := strings.TrimSpace(toolName); tool != "" {
		query += ` AND tool_name=?`
		args = append(args, tool)
	}
	if user := strings.TrimSpace(requestedBy); user != "" {
		query += ` AND requested_by=?`
		args = append(args, user)
	}
	db.auditMu.Lock()
	res, err := db.Exec(query, args...)
	db.auditMu.Unlock()
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		detail, _ := json.Marshal(map[string]interface{}{
			"count": n, "tool": strings.TrimSpace(toolName), "requested_by": strings.TrimSpace(requestedBy), "reason": strings.TrimSpace(reason),
		})
		if err := db.AppendEnvironmentAudit(environmentID, actor, "approval.invalidated", strings.TrimSpace(toolName), string(detail)); err != nil {
			return int(n), err
		}
	}
	return int(n), nil
}

// InvalidateEnvironmentApprovals revokes every outstanding approval in an
// environment (for example when an administrator revokes broad access).
func (db *DB) InvalidateEnvironmentApprovals(environmentID, reason, actor string) (int, error) {
	return db.invalidateEnvironmentApprovals(environmentID, "", "", reason, actor)
}

// InvalidateEnvironmentApprovalsForTool revokes outstanding approvals for one
// capability revision change (quarantine, revoke, replace).
func (db *DB) InvalidateEnvironmentApprovalsForTool(environmentID, toolName, reason, actor string) (int, error) {
	return db.invalidateEnvironmentApprovals(environmentID, toolName, "", reason, actor)
}

func (db *DB) invalidateEnvironmentApprovalsForMember(environmentID, userID, actor string) (int, error) {
	return db.invalidateEnvironmentApprovals(environmentID, "", userID, "membership revoked", actor)
}
