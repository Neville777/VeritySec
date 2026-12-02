package database

import (
	"database/sql"
	"encoding/json"
	"time"

	"veritysec/internal/artex"

	"go.uber.org/zap"
)

// --- Execution Audit Storage -------------------------------------------------

func (db *DB) InsertAuditEntry(e *artex.AuditEntry) error {
	constraintsJSON, _ := json.Marshal(e.Constraints)
	metadataJSON, _ := json.Marshal(e.Metadata)
	_, err := db.Exec(`INSERT INTO execution_audit_log
		(id, timestamp, event_type, actor, tool_name, execution_id, engagement_id, policy_id, decision, reason, constraints, target, metadata)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.Timestamp, e.EventType, e.Actor,
		nullIfEmpty(e.ToolName), nullIfEmpty(e.ExecutionID), nullIfEmpty(e.EngagementID),
		nullIfEmpty(e.PolicyID), nullIfEmpty(e.Decision), nullIfEmpty(e.Reason),
		string(constraintsJSON), nullIfEmpty(e.Target), string(metadataJSON),
	)
	if err != nil {
		db.logger.Warn("failed to insert audit entry", zap.Error(err))
	}
	return err
}

func (db *DB) ListAuditEntries(engagementID string, limit int) ([]*artex.AuditEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := db.Query(`SELECT id, timestamp, event_type, actor,
		COALESCE(tool_name,''), COALESCE(execution_id,''), COALESCE(engagement_id,''),
		COALESCE(policy_id,''), COALESCE(decision,''), COALESCE(reason,''),
		COALESCE(constraints,'[]'), COALESCE(target,''), COALESCE(metadata,'{}')
		FROM execution_audit_log WHERE engagement_id = ? ORDER BY timestamp DESC LIMIT ?`,
		engagementID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAuditEntries(rows)
}

func (db *DB) ListAuditEntriesByExecution(executionID string) ([]*artex.AuditEntry, error) {
	rows, err := db.Query(`SELECT id, timestamp, event_type, actor,
		COALESCE(tool_name,''), COALESCE(execution_id,''), COALESCE(engagement_id,''),
		COALESCE(policy_id,''), COALESCE(decision,''), COALESCE(reason,''),
		COALESCE(constraints,'[]'), COALESCE(target,''), COALESCE(metadata,'{}')
		FROM execution_audit_log WHERE execution_id = ? ORDER BY timestamp DESC`,
		executionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAuditEntries(rows)
}

func scanAuditEntries(rows *sql.Rows) ([]*artex.AuditEntry, error) {
	var out []*artex.AuditEntry
	for rows.Next() {
		var e artex.AuditEntry
		var constraintsJSON, metadataJSON string
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.EventType, &e.Actor,
			&e.ToolName, &e.ExecutionID, &e.EngagementID,
			&e.PolicyID, &e.Decision, &e.Reason,
			&constraintsJSON, &e.Target, &metadataJSON,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(constraintsJSON), &e.Constraints)
		_ = json.Unmarshal([]byte(metadataJSON), &e.Metadata)
		out = append(out, &e)
	}
	return out, rows.Err()
}

// --- Credential Storage ------------------------------------------------------

func (db *DB) InsertCredential(c *artex.IssuedCredential) error {
	scopeJSON := artex.MarshalScope(c.Scope)
	_, err := db.Exec(`INSERT INTO credential_issues
		(id, engagement_id, tool_name, execution_id, scope_json, issued_at, expires_at, revoked, revoked_at, revoke_reason)
		VALUES (?,?,?,?,?,?,?,0,NULL,NULL)`,
		c.ID, c.EngagementID, c.ToolName, c.ExecutionID, scopeJSON, c.IssuedAt, c.ExpiresAt,
	)
	return err
}

func (db *DB) GetCredential(id string) (*artex.IssuedCredential, error) {
	var c artex.IssuedCredential
	var scopeJSON string
	var revoked int
	var revokedAt sql.NullTime
	var revokeReason sql.NullString
	err := db.QueryRow(`SELECT id, engagement_id, tool_name, execution_id, scope_json,
		issued_at, expires_at, revoked, revoked_at, revoke_reason
		FROM credential_issues WHERE id = ?`, id).Scan(
		&c.ID, &c.EngagementID, &c.ToolName, &c.ExecutionID, &scopeJSON,
		&c.IssuedAt, &c.ExpiresAt, &revoked, &revokedAt, &revokeReason,
	)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, artex.ErrCredentialNotFound
		}
		return nil, err
	}
	c.Scope = artex.UnmarshalScope(scopeJSON)
	c.Revoked = revoked != 0
	if revokedAt.Valid {
		c.RevokedAt = &revokedAt.Time
	}
	if revokeReason.Valid {
		c.RevokeReason = revokeReason.String
	}
	return &c, nil
}

func (db *DB) RevokeCredential(id, reason string, revokedAt time.Time) error {
	res, err := db.Exec(`UPDATE credential_issues SET revoked = 1, revoked_at = ?, revoke_reason = ? WHERE id = ? AND revoked = 0`,
		revokedAt, reason, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return artex.ErrCredentialNotFound
	}
	return nil
}

func (db *DB) RevokeAllCredentials(engagementID string, reason string, revokedAt time.Time) (int64, error) {
	res, err := db.Exec(`UPDATE credential_issues SET revoked = 1, revoked_at = ?, revoke_reason = ?
		WHERE engagement_id = ? AND revoked = 0 AND expires_at > ?`,
		revokedAt, reason, engagementID, revokedAt)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (db *DB) CleanupExpiredCredentials(now time.Time) (int64, error) {
	res, err := db.Exec(`UPDATE credential_issues SET revoked = 1, revoke_reason = 'expired'
		WHERE revoked = 0 AND expires_at <= ?`, now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// --- Policy Storage ----------------------------------------------------------

func (db *DB) LoadPolicyRules(engagementID string) ([]artex.PolicyRule, error) {
	rows, err := db.Query(`SELECT id, name, priority, tool_pattern, action, constraints_json, conditions_json
		FROM execution_policy_rules WHERE engagement_id = ? ORDER BY priority`, engagementID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []artex.PolicyRule
	for rows.Next() {
		var r artex.PolicyRule
		var constraintsJSON, conditionsJSON string
		if err := rows.Scan(&r.ID, &r.Name, &r.Priority, &r.ToolPattern, &r.Action,
			&constraintsJSON, &conditionsJSON); err != nil {
			return nil, err
		}
		if constraintsJSON != "" {
			_ = json.Unmarshal([]byte(constraintsJSON), &r.Constraints)
		}
		if conditionsJSON != "" {
			_ = json.Unmarshal([]byte(conditionsJSON), &r.Conditions)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (db *DB) InsertPolicyRule(engagementID string, r *artex.PolicyRule) error {
	constraintsJSON, _ := json.Marshal(r.Constraints)
	conditionsJSON, _ := json.Marshal(r.Conditions)
	_, err := db.Exec(`INSERT INTO execution_policy_rules
		(id, engagement_id, name, priority, tool_pattern, action, constraints_json, conditions_json)
		VALUES (?,?,?,?,?,?,?,?)`,
		r.ID, engagementID, r.Name, r.Priority, r.ToolPattern, r.Action,
		string(constraintsJSON), string(conditionsJSON),
	)
	return err
}
