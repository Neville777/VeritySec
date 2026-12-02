package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"veritysec/internal/artex"
)

// UpsertToolRegistryEntry inserts or updates a tool registry entry.
func (db *DB) UpsertToolRegistryEntry(e *artex.ToolRegistryEntry) error {
	permsJSON, _ := json.Marshal(e.Permissions)
	approved := 0
	if e.Approved {
		approved = 1
	}
	var approvedAt, lastAssessed sql.NullTime
	if !e.ApprovedAt.IsZero() {
		approvedAt = sql.NullTime{Time: e.ApprovedAt, Valid: true}
	}
	if !e.LastAssessed.IsZero() {
		lastAssessed = sql.NullTime{Time: e.LastAssessed, Valid: true}
	}
	_, err := db.Exec(`INSERT INTO tool_registry (name, version, sha256_hash, permissions_json, max_risk_score, approved, approved_by, approved_at, last_assessed, assessment_hash, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(name, version) DO UPDATE SET
			sha256_hash=excluded.sha256_hash,
			permissions_json=excluded.permissions_json,
			max_risk_score=excluded.max_risk_score,
			approved=excluded.approved,
			approved_by=excluded.approved_by,
			approved_at=excluded.approved_at,
			last_assessed=excluded.last_assessed,
			assessment_hash=excluded.assessment_hash,
			updated_at=excluded.updated_at`,
		e.Name, e.Version, e.SHA256, string(permsJSON), e.MaxRiskScore,
		approved, e.ApprovedBy, approvedAt, lastAssessed, e.AssessmentHash,
		e.CreatedAt, e.UpdatedAt)
	return err
}

// GetToolRegistryEntry returns a specific tool version.
func (db *DB) GetToolRegistryEntry(name, version string) (*artex.ToolRegistryEntry, error) {
	return scanToolRegistryEntry(db.QueryRow(
		`SELECT name, version, sha256_hash, permissions_json, max_risk_score, approved, approved_by, approved_at, last_assessed, assessment_hash, created_at, updated_at
		FROM tool_registry WHERE name=? AND version=?`, name, version))
}

// GetToolRegistryLatestApproved returns the most recently approved version of a tool.
func (db *DB) GetToolRegistryLatestApproved(name string) (*artex.ToolRegistryEntry, error) {
	return scanToolRegistryEntry(db.QueryRow(
		`SELECT name, version, sha256_hash, permissions_json, max_risk_score, approved, approved_by, approved_at, last_assessed, assessment_hash, created_at, updated_at
		FROM tool_registry WHERE name=? AND approved=1 ORDER BY approved_at DESC LIMIT 1`, name))
}

// ListToolRegistryEntries returns all registered tools.
func (db *DB) ListToolRegistryEntries(approvedOnly bool) ([]*artex.ToolRegistryEntry, error) {
	query := `SELECT name, version, sha256_hash, permissions_json, max_risk_score, approved, approved_by, approved_at, last_assessed, assessment_hash, created_at, updated_at
		FROM tool_registry`
	if approvedOnly {
		query += ` WHERE approved=1`
	}
	query += ` ORDER BY name, version`
	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*artex.ToolRegistryEntry
	for rows.Next() {
		e, err := scanToolRegistryRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RevokeToolRegistryEntry marks a tool as not approved.
func (db *DB) RevokeToolRegistryEntry(name, version, reason string) error {
	res, err := db.Exec(`UPDATE tool_registry SET approved=0, updated_at=? WHERE name=? AND version=?`,
		time.Now().UTC(), name, version)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return artex.ErrToolNotRegistered
	}
	return nil
}

func scanToolRegistryEntry(row *sql.Row) (*artex.ToolRegistryEntry, error) {
	var e artex.ToolRegistryEntry
	var permsJSON string
	var approved int
	var approvedAt, lastAssessed sql.NullTime
	err := row.Scan(&e.Name, &e.Version, &e.SHA256, &permsJSON, &e.MaxRiskScore,
		&approved, &e.ApprovedBy, &approvedAt, &lastAssessed, &e.AssessmentHash,
		&e.CreatedAt, &e.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	e.Approved = approved == 1
	if approvedAt.Valid {
		e.ApprovedAt = approvedAt.Time
	}
	if lastAssessed.Valid {
		e.LastAssessed = lastAssessed.Time
	}
	_ = json.Unmarshal([]byte(permsJSON), &e.Permissions)
	return &e, nil
}

type toolRegistryScanner interface {
	Scan(dest ...any) error
}

func scanToolRegistryRow(s toolRegistryScanner) (*artex.ToolRegistryEntry, error) {
	var e artex.ToolRegistryEntry
	var permsJSON string
	var approved int
	var approvedAt, lastAssessed sql.NullTime
	err := s.Scan(&e.Name, &e.Version, &e.SHA256, &permsJSON, &e.MaxRiskScore,
		&approved, &e.ApprovedBy, &approvedAt, &lastAssessed, &e.AssessmentHash,
		&e.CreatedAt, &e.UpdatedAt)
	if err != nil {
		return nil, err
	}
	e.Approved = approved == 1
	if approvedAt.Valid {
		e.ApprovedAt = approvedAt.Time
	}
	if lastAssessed.Valid {
		e.LastAssessed = lastAssessed.Time
	}
	_ = json.Unmarshal([]byte(permsJSON), &e.Permissions)
	return &e, nil
}
