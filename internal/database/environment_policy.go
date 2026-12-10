package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Approval modes for environment execution. "inherit" keeps the application
// policy; "required" means executions should go through human approval; "auto"
// means the environment allows unattended execution within its capability and
// budget policy.
const (
	EnvironmentApprovalInherit  = "inherit"
	EnvironmentApprovalAuto     = "auto"
	EnvironmentApprovalRequired = "required"
)

// Capability status and trust values.
const (
	EnvironmentCapabilityAvailable   = "available"
	EnvironmentCapabilityDisabled    = "disabled"
	EnvironmentCapabilityQuarantined = "quarantined"

	EnvironmentCapabilityTrusted    = "trusted"
	EnvironmentCapabilityUnverified = "unverified"
	EnvironmentCapabilityUntrusted  = "untrusted"
)

// EnvironmentPolicy is the execution policy owned by an environment. A zero
// budget means "do not override the application budget".
type EnvironmentPolicy struct {
	EnvironmentID           string    `json:"environment_id"`
	RunTokenBudget          int       `json:"run_token_budget"`
	MaxConcurrentExecutions int       `json:"max_concurrent_executions"`
	ApprovalMode            string    `json:"approval_mode"`
	AllowedTools            []string  `json:"allowed_tools"`
	Version                 int       `json:"version"`
	UpdatedBy               string    `json:"updated_by,omitempty"`
	UpdatedAt               time.Time `json:"updated_at,omitempty"`
}

// EnvironmentCapability is the environment's state for one tool/capability.
type EnvironmentCapability struct {
	EnvironmentID string    `json:"environment_id"`
	ToolName      string    `json:"tool_name"`
	Status        string    `json:"status"`
	Trust         string    `json:"trust"`
	Note          string    `json:"note,omitempty"`
	UpdatedBy     string    `json:"updated_by,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// EnvironmentAuditEvent records governance changes made inside an environment.
type EnvironmentAuditEvent struct {
	ID            string    `json:"id"`
	EnvironmentID string    `json:"environment_id"`
	Actor         string    `json:"actor"`
	EventType     string    `json:"event_type"`
	Subject       string    `json:"subject,omitempty"`
	DetailJSON    string    `json:"detail_json,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

func (db *DB) initEnvironmentGovernance() error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_policies (
		environment_id TEXT PRIMARY KEY,
		run_token_budget INTEGER NOT NULL DEFAULT 0,
		max_concurrent_executions INTEGER NOT NULL DEFAULT 0,
		approval_mode TEXT NOT NULL DEFAULT 'inherit',
		allowed_tools TEXT NOT NULL DEFAULT '[]',
		version INTEGER NOT NULL DEFAULT 1,
		updated_by TEXT NOT NULL DEFAULT '',
		updated_at DATETIME NOT NULL)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_capabilities (
		environment_id TEXT NOT NULL,
		tool_name TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'available',
		trust TEXT NOT NULL DEFAULT 'unverified',
		note TEXT NOT NULL DEFAULT '',
		updated_by TEXT NOT NULL DEFAULT '',
		updated_at DATETIME NOT NULL,
		PRIMARY KEY (environment_id, tool_name))`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_audit_events (
		id TEXT PRIMARY KEY,
		environment_id TEXT NOT NULL,
		actor TEXT NOT NULL DEFAULT '',
		event_type TEXT NOT NULL,
		subject TEXT NOT NULL DEFAULT '',
		detail_json TEXT NOT NULL DEFAULT '{}',
		created_at DATETIME NOT NULL)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_audit_environment ON environment_audit_events(environment_id, created_at)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_approvals (
		id TEXT PRIMARY KEY,
		environment_id TEXT NOT NULL,
		conversation_id TEXT NOT NULL DEFAULT '',
		tool_name TEXT NOT NULL,
		arguments_hash TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'pending',
		requested_at DATETIME NOT NULL,
		expires_at DATETIME NOT NULL,
		decided_at DATETIME,
		decided_by TEXT NOT NULL DEFAULT '',
		decision_reason TEXT NOT NULL DEFAULT '',
		used_at DATETIME)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_approvals_env ON environment_approvals(environment_id, status, requested_at)`); err != nil {
		return err
	}
	return nil
}

// GetEnvironmentPolicy returns the stored policy, or a zero-value inherit
// policy when the environment has never set one.
func (db *DB) GetEnvironmentPolicy(environmentID string) (*EnvironmentPolicy, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	p := &EnvironmentPolicy{EnvironmentID: environmentID, ApprovalMode: EnvironmentApprovalInherit, AllowedTools: []string{}}
	var allowed string
	var updated string
	err := db.QueryRow(`SELECT run_token_budget, max_concurrent_executions, approval_mode, allowed_tools, version, updated_by, updated_at
		FROM environment_policies WHERE environment_id = ?`, environmentID).
		Scan(&p.RunTokenBudget, &p.MaxConcurrentExecutions, &p.ApprovalMode, &allowed, &p.Version, &p.UpdatedBy, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	p.AllowedTools = parseToolList(allowed)
	p.UpdatedAt, _ = parseActivityTime(updated)
	return p, nil
}

func parseToolList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{}
	}
	var tools []string
	if err := json.Unmarshal([]byte(raw), &tools); err != nil {
		return []string{}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(tools))
	for _, tool := range tools {
		tool = strings.TrimSpace(tool)
		if tool == "" || seen[tool] {
			continue
		}
		seen[tool] = true
		out = append(out, tool)
	}
	sort.Strings(out)
	return out
}

// UpdateEnvironmentPolicy writes a new policy version. When expectedVersion is
// non-negative the write fails if another writer changed the policy first.
func (db *DB) UpdateEnvironmentPolicy(p *EnvironmentPolicy, actor string, expectedVersion int) (*EnvironmentPolicy, error) {
	if p == nil {
		return nil, errors.New("policy is required")
	}
	environmentID := strings.TrimSpace(p.EnvironmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	if _, err := db.GetEnvironment(environmentID); err != nil {
		return nil, err
	}
	if p.RunTokenBudget < 0 {
		p.RunTokenBudget = 0
	}
	if p.MaxConcurrentExecutions < 0 {
		p.MaxConcurrentExecutions = 0
	}
	approval := strings.ToLower(strings.TrimSpace(p.ApprovalMode))
	switch approval {
	case EnvironmentApprovalAuto, EnvironmentApprovalRequired:
	case EnvironmentApprovalInherit, "":
		approval = EnvironmentApprovalInherit
	default:
		return nil, errors.New("approval_mode must be inherit, auto or required")
	}
	allowed := parseToolList(string(mustMarshal(p.AllowedTools)))
	if len(allowed) > 200 {
		return nil, errors.New("allowed_tools is limited to 200 entries")
	}
	now := time.Now().UTC()
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var currentVersion int
	err = tx.QueryRow(`SELECT version FROM environment_policies WHERE environment_id = ?`, environmentID).Scan(&currentVersion)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		currentVersion = 0
	case err != nil:
		return nil, err
	}
	if expectedVersion >= 0 && expectedVersion != currentVersion {
		return nil, fmt.Errorf("policy version conflict: expected %d, current %d", expectedVersion, currentVersion)
	}
	nextVersion := currentVersion + 1
	if _, err := tx.Exec(`INSERT INTO environment_policies (environment_id, run_token_budget, max_concurrent_executions, approval_mode, allowed_tools, version, updated_by, updated_at)
		VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(environment_id) DO UPDATE SET
			run_token_budget = excluded.run_token_budget,
			max_concurrent_executions = excluded.max_concurrent_executions,
			approval_mode = excluded.approval_mode,
			allowed_tools = excluded.allowed_tools,
			version = excluded.version,
			updated_by = excluded.updated_by,
			updated_at = excluded.updated_at`,
		environmentID, p.RunTokenBudget, p.MaxConcurrentExecutions, approval, mustMarshalString(allowed), nextVersion, strings.TrimSpace(actor), now); err != nil {
		return nil, err
	}
	detail := mustMarshalString(map[string]interface{}{
		"version": nextVersion, "run_token_budget": p.RunTokenBudget,
		"max_concurrent_executions": p.MaxConcurrentExecutions,
		"approval_mode":             approval, "allowed_tools": allowed,
	})
	if err := insertEnvironmentAudit(tx, environmentID, actor, "policy.updated", "", detail, now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return db.GetEnvironmentPolicy(environmentID)
}

// SetEnvironmentCapability records the environment's state for a capability.
func (db *DB) SetEnvironmentCapability(environmentID, toolName, status, trust, note, actor string) (*EnvironmentCapability, error) {
	environmentID = strings.TrimSpace(environmentID)
	toolName = strings.TrimSpace(toolName)
	status = strings.ToLower(strings.TrimSpace(status))
	trust = strings.ToLower(strings.TrimSpace(trust))
	if environmentID == "" || toolName == "" {
		return nil, errors.New("environment_id and tool_name are required")
	}
	switch status {
	case EnvironmentCapabilityAvailable, EnvironmentCapabilityDisabled, EnvironmentCapabilityQuarantined:
	default:
		return nil, errors.New("status must be available, disabled or quarantined")
	}
	if trust == "" {
		trust = EnvironmentCapabilityUnverified
	}
	switch trust {
	case EnvironmentCapabilityTrusted, EnvironmentCapabilityUnverified, EnvironmentCapabilityUntrusted:
	default:
		return nil, errors.New("trust must be trusted, unverified or untrusted")
	}
	if _, err := db.GetEnvironment(environmentID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO environment_capabilities (environment_id, tool_name, status, trust, note, updated_by, updated_at)
		VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(environment_id, tool_name) DO UPDATE SET
			status = excluded.status, trust = excluded.trust, note = excluded.note,
			updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
		environmentID, toolName, status, trust, strings.TrimSpace(note), strings.TrimSpace(actor), now); err != nil {
		return nil, err
	}
	detail := mustMarshalString(map[string]string{"status": status, "trust": trust})
	if err := insertEnvironmentAudit(tx, environmentID, actor, "capability.updated", toolName, detail, now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &EnvironmentCapability{EnvironmentID: environmentID, ToolName: toolName, Status: status, Trust: trust, Note: note, UpdatedBy: actor, UpdatedAt: now}, nil
}

// ListEnvironmentCapabilities returns capability rows, optionally filtered by status.
func (db *DB) ListEnvironmentCapabilities(environmentID, status string, limit int) ([]*EnvironmentCapability, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query := `SELECT environment_id, tool_name, status, trust, note, updated_by, updated_at FROM environment_capabilities WHERE environment_id = ?`
	args := []interface{}{environmentID}
	if s := strings.ToLower(strings.TrimSpace(status)); s != "" {
		query += ` AND status = ?`
		args = append(args, s)
	}
	query += ` ORDER BY tool_name LIMIT ?`
	args = append(args, limit)
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*EnvironmentCapability{}
	for rows.Next() {
		c := &EnvironmentCapability{}
		var updated string
		if err := rows.Scan(&c.EnvironmentID, &c.ToolName, &c.Status, &c.Trust, &c.Note, &c.UpdatedBy, &updated); err != nil {
			return nil, err
		}
		c.UpdatedAt, _ = parseActivityTime(updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

// environmentMetadataTool reports whether a tool is part of the environment
// observability/control plane and therefore remains usable even when an
// environment restricts its capability allowlist.
// EnvironmentMetadataTool reports whether a tool is part of the environment
// control plane and therefore exempt from approval holds.
func EnvironmentMetadataTool(toolName string) bool {
	return environmentMetadataTool(toolName)
}

func environmentMetadataTool(toolName string) bool {
	switch toolName {
	case "tool_search", "environment_activity", "environment_investigations", "environment_policy",
		"investigation_status", "investigation_check", "get_tool_execution", "wait_tool_execution",
		"read_evidence", "query_execution_result":
		return true
	}
	return false
}

// EnvironmentToolAllowed applies the environment's capability state and tool
// allowlist to a tool call. It returns a caller-facing reason when denied.
func (db *DB) EnvironmentToolAllowed(environmentID, toolName string) (bool, string) {
	environmentID = strings.TrimSpace(environmentID)
	toolName = strings.TrimSpace(toolName)
	if environmentID == "" || toolName == "" {
		return true, ""
	}
	var status, trust string
	err := db.QueryRow(`SELECT status, trust FROM environment_capabilities WHERE environment_id = ? AND tool_name = ?`, environmentID, toolName).Scan(&status, &trust)
	if err == nil {
		switch strings.ToLower(status) {
		case EnvironmentCapabilityDisabled:
			return false, fmt.Sprintf("capability %s is disabled in environment %s", toolName, environmentID)
		case EnvironmentCapabilityQuarantined:
			return false, fmt.Sprintf("capability %s is quarantined in environment %s", toolName, environmentID)
		}
		if strings.EqualFold(trust, EnvironmentCapabilityUntrusted) {
			return false, fmt.Sprintf("capability %s is untrusted in environment %s", toolName, environmentID)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, "failed to read environment capability state: " + err.Error()
	}
	policy, err := db.GetEnvironmentPolicy(environmentID)
	if err != nil {
		return false, "failed to read environment policy: " + err.Error()
	}
	if len(policy.AllowedTools) == 0 || environmentMetadataTool(toolName) {
		return true, ""
	}
	for _, allowed := range policy.AllowedTools {
		if strings.EqualFold(allowed, toolName) {
			return true, ""
		}
	}
	return false, fmt.Sprintf("tool %s is not in the allowlist of environment %s", toolName, environmentID)
}

// EnvironmentRunTokenBudget returns the environment's per-run token budget, or 0.
func (db *DB) EnvironmentRunTokenBudget(environmentID string) int {
	policy, err := db.GetEnvironmentPolicy(environmentID)
	if err != nil || policy == nil {
		return 0
	}
	return policy.RunTokenBudget
}

// AppendEnvironmentAudit records a governance event outside a transaction.
func (db *DB) AppendEnvironmentAudit(environmentID, actor, eventType, subject, detailJSON string) error {
	now := time.Now().UTC()
	return insertEnvironmentAudit(db, environmentID, actor, eventType, subject, detailJSON, now)
}

type execer interface {
	Exec(query string, args ...interface{}) (sql.Result, error)
}

func insertEnvironmentAudit(e execer, environmentID, actor, eventType, subject, detailJSON string, at time.Time) error {
	detailJSON = strings.TrimSpace(detailJSON)
	if detailJSON == "" {
		detailJSON = "{}"
	}
	_, err := e.Exec(`INSERT INTO environment_audit_events (id, environment_id, actor, event_type, subject, detail_json, created_at)
		VALUES (?,?,?,?,?,?,?)`, uuid.NewString(), environmentID, strings.TrimSpace(actor), eventType, subject, detailJSON, at)
	return err
}

// ListEnvironmentAudit returns governance events newest first.
func (db *DB) ListEnvironmentAudit(environmentID string, limit int) ([]*EnvironmentAuditEvent, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := db.Query(`SELECT id, environment_id, actor, event_type, subject, detail_json, created_at
		FROM environment_audit_events WHERE environment_id = ? ORDER BY created_at DESC LIMIT ?`, environmentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EnvironmentAuditEvent
	for rows.Next() {
		e := &EnvironmentAuditEvent{}
		var created string
		if err := rows.Scan(&e.ID, &e.EnvironmentID, &e.Actor, &e.EventType, &e.Subject, &e.DetailJSON, &created); err != nil {
			return nil, err
		}
		e.CreatedAt, _ = parseActivityTime(created)
		out = append(out, e)
	}
	return out, rows.Err()
}

func mustMarshal(v interface{}) []byte {
	b, _ := json.Marshal(v)
	return b
}

func mustMarshalString(v interface{}) string {
	return string(mustMarshal(v))
}
