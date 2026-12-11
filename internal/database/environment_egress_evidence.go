package database

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ExecutionEgressPin records the exact egress profile revision an execution
// started with. It is written once (INSERT OR IGNORE), so a later profile change
// or an execution recovery cannot silently move the execution to a new path.
type ExecutionEgressPin struct {
	ExecutionID    string    `json:"execution_id"`
	EnvironmentID  string    `json:"environment_id"`
	ConversationID string    `json:"conversation_id,omitempty"`
	ToolName       string    `json:"tool_name"`
	ProfileName    string    `json:"profile_name"`
	ProfileVersion int       `json:"profile_version"`
	Runtime        string    `json:"runtime"`
	SnapshotJSON   string    `json:"snapshot_json"`
	CreatedAt      time.Time `json:"created_at"`
}

// EgressVerification is an independent observation of the path an execution used.
type EgressVerification struct {
	ID             string    `json:"id"`
	ExecutionID    string    `json:"execution_id"`
	EnvironmentID  string    `json:"environment_id"`
	ProfileName    string    `json:"profile_name"`
	ProfileVersion int       `json:"profile_version"`
	Status         string    `json:"status"`
	Method         string    `json:"method"`
	ObservedIP     string    `json:"observed_ip,omitempty"`
	Detail         string    `json:"detail,omitempty"`
	Actor          string    `json:"actor,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// Verification statuses distinguish observing an address from matching the
// environment's expected egress identity.
const (
	EgressVerificationObserved   = "observed"
	EgressVerificationMatched    = "matched"
	EgressVerificationMismatched = "mismatched"
	EgressVerificationFailed     = "verification_failed"
	// EgressVerificationVerified is kept as an alias for matched.
	EgressVerificationVerified = EgressVerificationMatched
)

func (db *DB) initEnvironmentEgressEvidence() error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS environment_execution_egress (
			execution_id TEXT PRIMARY KEY,
			environment_id TEXT NOT NULL,
			conversation_id TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL,
			profile_name TEXT NOT NULL,
			profile_version INTEGER NOT NULL,
			runtime TEXT NOT NULL DEFAULT 'host',
			snapshot_json TEXT NOT NULL DEFAULT '{}',
			created_at DATETIME NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_environment_execution_egress_env ON environment_execution_egress(environment_id, created_at)`,
		`CREATE TABLE IF NOT EXISTS environment_egress_verifications (
			id TEXT PRIMARY KEY,
			execution_id TEXT NOT NULL,
			environment_id TEXT NOT NULL,
			profile_name TEXT NOT NULL DEFAULT '',
			profile_version INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL,
			method TEXT NOT NULL DEFAULT '',
			observed_ip TEXT NOT NULL DEFAULT '',
			detail TEXT NOT NULL DEFAULT '',
			actor TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_environment_egress_verifications_env ON environment_egress_verifications(environment_id, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_environment_egress_verifications_exec ON environment_egress_verifications(execution_id)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// PinExecutionEgress stores the profile revision once. A resumed execution keeps
// its original pin even if the environment profile changed meanwhile.
func (db *DB) PinExecutionEgress(pin ExecutionEgressPin) error {
	pin.ExecutionID = strings.TrimSpace(pin.ExecutionID)
	pin.EnvironmentID = strings.TrimSpace(pin.EnvironmentID)
	if pin.ExecutionID == "" || pin.EnvironmentID == "" {
		return errors.New("execution_id and environment_id are required")
	}
	if pin.Runtime == "" {
		pin.Runtime = "host"
	}
	if pin.SnapshotJSON == "" {
		pin.SnapshotJSON = "{}"
	}
	_, err := db.Exec(`INSERT OR IGNORE INTO environment_execution_egress
		(execution_id, environment_id, conversation_id, tool_name, profile_name, profile_version, runtime, snapshot_json, created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		pin.ExecutionID, pin.EnvironmentID, strings.TrimSpace(pin.ConversationID), pin.ToolName,
		pin.ProfileName, pin.ProfileVersion, pin.Runtime, pin.SnapshotJSON, time.Now().UTC())
	return err
}

func (db *DB) GetExecutionEgressPin(executionID string) (*ExecutionEgressPin, error) {
	executionID = strings.TrimSpace(executionID)
	if executionID == "" {
		return nil, errors.New("execution_id is required")
	}
	pin := &ExecutionEgressPin{}
	var created string
	err := db.QueryRow(`SELECT execution_id, environment_id, conversation_id, tool_name, profile_name, profile_version, runtime, snapshot_json, created_at
		FROM environment_execution_egress WHERE execution_id=?`, executionID).
		Scan(&pin.ExecutionID, &pin.EnvironmentID, &pin.ConversationID, &pin.ToolName, &pin.ProfileName,
			&pin.ProfileVersion, &pin.Runtime, &pin.SnapshotJSON, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	pin.CreatedAt, _ = parseActivityTime(created)
	return pin, nil
}

func (db *DB) RecordEgressVerification(v *EgressVerification) error {
	if v == nil || strings.TrimSpace(v.ExecutionID) == "" || strings.TrimSpace(v.EnvironmentID) == "" {
		return errors.New("execution_id and environment_id are required")
	}
	switch v.Status {
	case EgressVerificationObserved, EgressVerificationMatched, EgressVerificationMismatched, EgressVerificationFailed:
	default:
		return errors.New("verification status must be observed, matched, mismatched or verification_failed")
	}
	v.ID = uuid.NewString()
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now().UTC()
	}
	_, err := db.Exec(`INSERT INTO environment_egress_verifications
		(id, execution_id, environment_id, profile_name, profile_version, status, method, observed_ip, detail, actor, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		v.ID, v.ExecutionID, v.EnvironmentID, v.ProfileName, v.ProfileVersion, v.Status, v.Method,
		strings.TrimSpace(v.ObservedIP), strings.TrimSpace(v.Detail), strings.TrimSpace(v.Actor), v.CreatedAt)
	return err
}

func (db *DB) ListEgressVerifications(environmentID, executionID string, limit int) ([]*EgressVerification, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `SELECT id, execution_id, environment_id, profile_name, profile_version, status, method, observed_ip, detail, actor, created_at
		FROM environment_egress_verifications WHERE environment_id=?`
	args := []interface{}{strings.TrimSpace(environmentID)}
	if executionID = strings.TrimSpace(executionID); executionID != "" {
		query += ` AND execution_id=?`
		args = append(args, executionID)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*EgressVerification{}
	for rows.Next() {
		v := &EgressVerification{}
		var created string
		if err := rows.Scan(&v.ID, &v.ExecutionID, &v.EnvironmentID, &v.ProfileName, &v.ProfileVersion, &v.Status,
			&v.Method, &v.ObservedIP, &v.Detail, &v.Actor, &created); err != nil {
			return nil, err
		}
		v.CreatedAt, _ = parseActivityTime(created)
		out = append(out, v)
	}
	return out, rows.Err()
}
