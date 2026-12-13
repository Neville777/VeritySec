package database

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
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

// Capability lifecycle states. Discovery, installation and validation never
// grant execution by themselves; only approved or active capabilities run.
const (
	CapabilityStateDiscovered  = "discovered"
	CapabilityStateInstalled   = "installed"
	CapabilityStateValidating  = "validating"
	CapabilityStateUnverified  = "unverified"
	CapabilityStateVerified    = "verified"
	CapabilityStateApproved    = "approved"
	CapabilityStateActive      = "active"
	CapabilityStateQuarantined = "quarantined"
	CapabilityStateRevoked     = "revoked"
)

// EnvironmentPolicy is the execution policy owned by an environment. A zero
// budget means "do not override the application budget".
type EnvironmentPolicy struct {
	EnvironmentID           string    `json:"environment_id"`
	RunTokenBudget          int       `json:"run_token_budget"`
	BudgetTokensTotal       int       `json:"budget_tokens_total"`
	BudgetUsed              int       `json:"budget_used"`
	MaxConcurrentExecutions int       `json:"max_concurrent_executions"`
	ApprovalMode            string    `json:"approval_mode"`
	AllowedTools            []string  `json:"allowed_tools"`
	Version                 int       `json:"version"`
	UpdatedBy               string    `json:"updated_by,omitempty"`
	UpdatedAt               time.Time `json:"updated_at,omitempty"`
}

// EnvironmentCapability is the environment's state for one tool/capability.
// State is the canonical lifecycle position; Status and Trust are the derived
// execution gates kept for compatibility with v1 enforcement.
type EnvironmentCapability struct {
	EnvironmentID         string    `json:"environment_id"`
	ToolName              string    `json:"tool_name"`
	State                 string    `json:"state"`
	Status                string    `json:"status"`
	Trust                 string    `json:"trust"`
	Note                  string    `json:"note,omitempty"`
	Source                string    `json:"source,omitempty"`
	Implementation        string    `json:"implementation,omitempty"`
	ImplementationVersion string    `json:"implementation_version,omitempty"`
	ManifestHash          string    `json:"manifest_hash,omitempty"`
	Dependencies          []string  `json:"dependencies,omitempty"`
	ValidationResult      string    `json:"validation_result,omitempty"`
	ValidationDetail      string    `json:"validation_detail,omitempty"`
	ValidatedBy           string    `json:"validated_by,omitempty"`
	ValidatedAt           time.Time `json:"validated_at,omitempty"`
	InstalledBy           string    `json:"installed_by,omitempty"`
	InstalledAt           time.Time `json:"installed_at,omitempty"`
	ApprovedBy            string    `json:"approved_by,omitempty"`
	ApprovedAt            time.Time `json:"approved_at,omitempty"`
	ActivatedBy           string    `json:"activated_by,omitempty"`
	ActivatedAt           time.Time `json:"activated_at,omitempty"`
	QuarantinedFrom       string    `json:"quarantined_from,omitempty"`
	ReplacedBy            string    `json:"replaced_by,omitempty"`
	Reason                string    `json:"reason,omitempty"`
	Version               int       `json:"version"`
	UpdatedBy             string    `json:"updated_by,omitempty"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// EnvironmentCapabilityVersion is one immutable snapshot in a capability's
// lifecycle history.
type EnvironmentCapabilityVersion struct {
	ID                    string    `json:"id"`
	EnvironmentID         string    `json:"environment_id"`
	ToolName              string    `json:"tool_name"`
	Revision              int       `json:"revision"`
	State                 string    `json:"state"`
	Source                string    `json:"source,omitempty"`
	Implementation        string    `json:"implementation,omitempty"`
	ImplementationVersion string    `json:"implementation_version,omitempty"`
	ManifestHash          string    `json:"manifest_hash,omitempty"`
	Dependencies          []string  `json:"dependencies,omitempty"`
	ValidationResult      string    `json:"validation_result,omitempty"`
	ValidationDetail      string    `json:"validation_detail,omitempty"`
	Note                  string    `json:"note,omitempty"`
	Actor                 string    `json:"actor,omitempty"`
	Reason                string    `json:"reason,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
}

// EnvironmentAuditEvent records governance changes made inside an environment.
type EnvironmentAuditEvent struct {
	ID            string    `json:"id"`
	EnvironmentID string    `json:"environment_id"`
	Actor         string    `json:"actor"`
	EventType     string    `json:"event_type"`
	Subject       string    `json:"subject,omitempty"`
	DetailJSON    string    `json:"detail_json,omitempty"`
	PrevHash      string    `json:"prev_hash,omitempty"`
	Hash          string    `json:"hash,omitempty"`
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
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_capability_versions (
		id TEXT PRIMARY KEY,
		environment_id TEXT NOT NULL,
		tool_name TEXT NOT NULL,
		revision INTEGER NOT NULL,
		state TEXT NOT NULL,
		source TEXT NOT NULL DEFAULT '',
		implementation TEXT NOT NULL DEFAULT '',
		implementation_version TEXT NOT NULL DEFAULT '',
		manifest_hash TEXT NOT NULL DEFAULT '',
		dependencies TEXT NOT NULL DEFAULT '[]',
		validation_result TEXT NOT NULL DEFAULT '',
		validation_detail TEXT NOT NULL DEFAULT '',
		note TEXT NOT NULL DEFAULT '',
		actor TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_capability_versions_tool ON environment_capability_versions(environment_id, tool_name, revision)`); err != nil {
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
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_reservations (
		id TEXT PRIMARY KEY,
		environment_id TEXT NOT NULL,
		conversation_id TEXT NOT NULL DEFAULT '',
		run_key TEXT NOT NULL DEFAULT '',
		execution_id TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL,
		amount INTEGER NOT NULL DEFAULT 0,
		used INTEGER NOT NULL DEFAULT 0,
		status TEXT NOT NULL DEFAULT 'active',
		created_at DATETIME NOT NULL,
		expires_at DATETIME NOT NULL)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_reservations_env ON environment_reservations(environment_id, kind, status)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_reservations_exec ON environment_reservations(execution_id)`); err != nil {
		return err
	}
	// Columns added after v1. ALTER TABLE ADD COLUMN is not idempotent in old
	// SQLite, so tolerate the duplicate-column error.
	for _, col := range []struct{ table, column, ddl string }{
		{"environment_policies", "budget_tokens_total", "INTEGER NOT NULL DEFAULT 0"},
		{"environment_policies", "budget_used", "INTEGER NOT NULL DEFAULT 0"},
		{"environment_capabilities", "version", "INTEGER NOT NULL DEFAULT 1"},
		{"environment_capabilities", "state", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "source", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "implementation", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "implementation_version", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "manifest_hash", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "dependencies", "TEXT NOT NULL DEFAULT '[]'"},
		{"environment_capabilities", "validation_result", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "validation_detail", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "validated_by", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "validated_at", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "installed_by", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "installed_at", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "approved_by", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "approved_at", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "activated_by", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "activated_at", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "quarantined_from", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "replaced_by", "TEXT NOT NULL DEFAULT ''"},
		{"environment_capabilities", "reason", "TEXT NOT NULL DEFAULT ''"},
		{"environment_approvals", "requested_by", "TEXT NOT NULL DEFAULT ''"},
		{"environment_approvals", "policy_version", "INTEGER NOT NULL DEFAULT 0"},
		{"environment_approvals", "capability_version", "INTEGER NOT NULL DEFAULT 0"},
		{"environment_approvals", "request_key", "TEXT NOT NULL DEFAULT ''"},
		{"environment_approvals", "used_by_execution_id", "TEXT NOT NULL DEFAULT ''"},
		{"environment_approvals", "egress_version", "INTEGER NOT NULL DEFAULT 0"},
		{"environment_audit_events", "prev_hash", "TEXT NOT NULL DEFAULT ''"},
		{"environment_audit_events", "hash", "TEXT NOT NULL DEFAULT ''"},
	} {
		if _, err := db.Exec(`ALTER TABLE ` + col.table + ` ADD COLUMN ` + col.column + ` ` + col.ddl); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
				return err
			}
		}
	}
	if err := db.backfillCapabilityLifecycleStates(); err != nil {
		return err
	}
	if err := db.backfillEnvironmentAuditChain(); err != nil {
		return err
	}
	return nil
}

// backfillCapabilityLifecycleStates maps v1 status/trust rows onto lifecycle
// states exactly once, preserving their previous execution outcome.
func (db *DB) backfillCapabilityLifecycleStates() error {
	for _, stmt := range []string{
		`UPDATE environment_capabilities SET state='active' WHERE state='' AND status='available'`,
		`UPDATE environment_capabilities SET state='quarantined' WHERE state='' AND status='quarantined'`,
		`UPDATE environment_capabilities SET state='installed' WHERE state=''`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// DefaultPolicyDefaults are the application-level budget defaults used to seed
// an environment's policy when no explicit policy has been set. The caller
// populates them from config; zero values mean "no limit".
type DefaultPolicyDefaults struct {
	RunTokenBudget          int
	MaxConcurrentExecutions int
}

// EnsureDefaultPolicy persists a policy row for the environment if none exists,
// seeded from the application defaults. It is idempotent: concurrent calls and
// retries never overwrite a policy that was explicitly set. Returns the
// effective policy (existing or newly created).
func (db *DB) EnsureDefaultPolicy(environmentID string, defaults DefaultPolicyDefaults) (*EnvironmentPolicy, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT OR IGNORE INTO environment_policies
		(environment_id, run_token_budget, budget_tokens_total, max_concurrent_executions, approval_mode, allowed_tools, version, updated_by, updated_at)
		VALUES (?, ?, 0, ?, ?, '[]', 1, 'system:init', ?)`,
		environmentID, defaults.RunTokenBudget, defaults.MaxConcurrentExecutions, EnvironmentApprovalInherit, now)
	if err != nil {
		return nil, fmt.Errorf("ensure default policy: %w", err)
	}
	return db.GetEnvironmentPolicy(environmentID)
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
	err := db.QueryRow(`SELECT run_token_budget, budget_tokens_total, budget_used, max_concurrent_executions, approval_mode, allowed_tools, version, updated_by, updated_at
		FROM environment_policies WHERE environment_id = ?`, environmentID).
		Scan(&p.RunTokenBudget, &p.BudgetTokensTotal, &p.BudgetUsed, &p.MaxConcurrentExecutions, &p.ApprovalMode, &allowed, &p.Version, &p.UpdatedBy, &updated)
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
	if p.BudgetTokensTotal < 0 {
		p.BudgetTokensTotal = 0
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
	if _, err := tx.Exec(`INSERT INTO environment_policies (environment_id, run_token_budget, budget_tokens_total, max_concurrent_executions, approval_mode, allowed_tools, version, updated_by, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT(environment_id) DO UPDATE SET
			run_token_budget = excluded.run_token_budget,
			budget_tokens_total = excluded.budget_tokens_total,
			max_concurrent_executions = excluded.max_concurrent_executions,
			approval_mode = excluded.approval_mode,
			allowed_tools = excluded.allowed_tools,
			version = excluded.version,
			updated_by = excluded.updated_by,
			updated_at = excluded.updated_at`,
		environmentID, p.RunTokenBudget, p.BudgetTokensTotal, p.MaxConcurrentExecutions, approval, mustMarshalString(allowed), nextVersion, strings.TrimSpace(actor), now); err != nil {
		return nil, err
	}
	detail := mustMarshalString(map[string]interface{}{
		"version": nextVersion, "run_token_budget": p.RunTokenBudget,
		"budget_tokens_total":       p.BudgetTokensTotal,
		"max_concurrent_executions": p.MaxConcurrentExecutions,
		"approval_mode":             approval, "allowed_tools": allowed,
	})
	if err := db.insertEnvironmentAudit(tx, environmentID, actor, "policy.updated", "", detail, now); err != nil {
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
	// The legacy override writes the effective execution gate directly. An
	// available capability is executable, which corresponds to the active
	// lifecycle state; disabled and quarantined stay non-executable.
	state := CapabilityStateInstalled
	switch status {
	case EnvironmentCapabilityAvailable:
		state = CapabilityStateActive
	case EnvironmentCapabilityQuarantined:
		state = CapabilityStateQuarantined
	}
	if _, err := tx.Exec(`INSERT INTO environment_capabilities (environment_id, tool_name, state, status, trust, note, version, updated_by, updated_at)
		VALUES (?,?,?,?,?,?,1,?,?)
		ON CONFLICT(environment_id, tool_name) DO UPDATE SET
			state = excluded.state, status = excluded.status, trust = excluded.trust, note = excluded.note,
			version = environment_capabilities.version + 1,
			updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
		environmentID, toolName, state, status, trust, strings.TrimSpace(note), strings.TrimSpace(actor), now); err != nil {
		return nil, err
	}
	detail := mustMarshalString(map[string]string{"status": status, "trust": trust, "state": state})
	if err := db.insertEnvironmentAudit(tx, environmentID, actor, "capability.updated", toolName, detail, now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &EnvironmentCapability{EnvironmentID: environmentID, ToolName: toolName, State: state, Status: status, Trust: trust, Note: note, UpdatedBy: actor, UpdatedAt: now}, nil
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
	query := `SELECT ` + environmentCapabilityCols + ` FROM environment_capabilities WHERE environment_id = ?`
	args := []interface{}{environmentID}
	if s := strings.ToLower(strings.TrimSpace(status)); s != "" {
		// v1 callers filter by status; lifecycle callers filter by state. Match
		// either so both stay meaningful.
		query += ` AND (status = ? OR state = ?)`
		args = append(args, s, s)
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
		c, err := scanEnvironmentCapability(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

const environmentCapabilityCols = `environment_id, tool_name, COALESCE(state,''), status, trust, note,
	COALESCE(source,''), COALESCE(implementation,''), COALESCE(implementation_version,''),
	COALESCE(manifest_hash,''), COALESCE(dependencies,'[]'), COALESCE(validation_result,''),
	COALESCE(validation_detail,''), COALESCE(validated_by,''), COALESCE(validated_at,''),
	COALESCE(installed_by,''), COALESCE(installed_at,''), COALESCE(approved_by,''), COALESCE(approved_at,''),
	COALESCE(activated_by,''), COALESCE(activated_at,''), COALESCE(quarantined_from,''),
	COALESCE(replaced_by,''), COALESCE(reason,''), COALESCE(version,1), COALESCE(updated_by,''), updated_at`

func scanEnvironmentCapability(r rowScanner) (*EnvironmentCapability, error) {
	c := &EnvironmentCapability{}
	var deps string
	var validatedAt, installedAt, approvedAt, activatedAt, updated string
	if err := r.Scan(&c.EnvironmentID, &c.ToolName, &c.State, &c.Status, &c.Trust, &c.Note,
		&c.Source, &c.Implementation, &c.ImplementationVersion, &c.ManifestHash, &deps,
		&c.ValidationResult, &c.ValidationDetail, &c.ValidatedBy, &validatedAt,
		&c.InstalledBy, &installedAt, &c.ApprovedBy, &approvedAt,
		&c.ActivatedBy, &activatedAt, &c.QuarantinedFrom, &c.ReplacedBy, &c.Reason,
		&c.Version, &c.UpdatedBy, &updated); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(deps), &c.Dependencies)
	c.ValidatedAt, _ = parseActivityTime(validatedAt)
	c.InstalledAt, _ = parseActivityTime(installedAt)
	c.ApprovedAt, _ = parseActivityTime(approvedAt)
	c.ActivatedAt, _ = parseActivityTime(activatedAt)
	c.UpdatedAt, _ = parseActivityTime(updated)
	return c, nil
}

// GetEnvironmentCapability returns one capability state, or sql.ErrNoRows.
func (db *DB) GetEnvironmentCapability(environmentID, toolName string) (*EnvironmentCapability, error) {
	row := db.QueryRow(`SELECT `+environmentCapabilityCols+` FROM environment_capabilities WHERE environment_id=? AND tool_name=?`,
		strings.TrimSpace(environmentID), strings.TrimSpace(toolName))
	return scanEnvironmentCapability(row)
}

// CapabilityHistory returns immutable lifecycle snapshots, newest first.
func (db *DB) CapabilityHistory(environmentID, toolName string, limit int) ([]*EnvironmentCapabilityVersion, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := db.Query(`SELECT id, environment_id, tool_name, revision, state, source, implementation,
		implementation_version, manifest_hash, dependencies, validation_result, validation_detail, note,
		actor, reason, created_at
		FROM environment_capability_versions WHERE environment_id=? AND tool_name=? ORDER BY revision DESC LIMIT ?`,
		strings.TrimSpace(environmentID), strings.TrimSpace(toolName), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*EnvironmentCapabilityVersion{}
	for rows.Next() {
		v := &EnvironmentCapabilityVersion{}
		var deps, created string
		if err := rows.Scan(&v.ID, &v.EnvironmentID, &v.ToolName, &v.Revision, &v.State, &v.Source, &v.Implementation,
			&v.ImplementationVersion, &v.ManifestHash, &deps, &v.ValidationResult, &v.ValidationDetail, &v.Note,
			&v.Actor, &v.Reason, &created); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(deps), &v.Dependencies)
		v.CreatedAt, _ = parseActivityTime(created)
		out = append(out, v)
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
	case "tool_search", "environment_activity", "environment_investigations", "environment_policy", "environment_capabilities",
		"investigation_status", "investigation_check", "get_tool_execution", "wait_tool_execution",
		"read_evidence", "query_execution_result":
		return true
	}
	return false
}

// workspaceFileTool reports tools that only move files inside the conversation's own workspace (publish_file copies
// between a participant's private directory and the same conversation's shared/ directory; it never touches a
// target and never egresses). They are governed like the framework file tools: an explicit allowlist that permits
// write_file or edit_file also permits them, one that lists neither still blocks them.
func workspaceFileTool(toolName string) bool {
	return strings.EqualFold(strings.TrimSpace(toolName), "publish_file")
}

func workspaceWriteFileTool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "write_file", "edit_file":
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
	var status, trust, state string
	err := db.QueryRow(`SELECT status, trust, COALESCE(state,'') FROM environment_capabilities WHERE environment_id = ? AND tool_name = ?`, environmentID, toolName).Scan(&status, &trust, &state)
	if err == nil {
		if state != "" && !CapabilityStateExecutable(state) {
			return false, fmt.Sprintf("capability %s is %s in environment %s; it must be approved and active before execution", toolName, state, environmentID)
		}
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
		if workspaceFileTool(toolName) && workspaceWriteFileTool(allowed) {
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
	return db.insertEnvironmentAudit(db, environmentID, actor, eventType, subject, detailJSON, now)
}

type auditExecer interface {
	Exec(query string, args ...interface{}) (sql.Result, error)
	QueryRow(query string, args ...interface{}) *sql.Row
}

// canonicalAuditEvent is the byte string committed to the chain. Field order is
// fixed; values are length-prefixed so separators cannot be forged by content.
func canonicalAuditEvent(id, environmentID, actor, eventType, subject, detailJSON string, at time.Time) string {
	parts := []string{id, environmentID, actor, eventType, subject, detailJSON, at.UTC().Format(time.RFC3339Nano)}
	var b strings.Builder
	for _, p := range parts {
		fmt.Fprintf(&b, "%d:%s", len(p), p)
	}
	return b.String()
}

// insertEnvironmentAudit appends one hash-linked event. The previous hash is the
// last event in the environment's chain. Deletion, reordering or modification
// of any row makes verification fail at that point.
func (db *DB) insertEnvironmentAudit(e auditExecer, environmentID, actor, eventType, subject, detailJSON string, at time.Time) error {
	detailJSON = strings.TrimSpace(detailJSON)
	if detailJSON == "" {
		detailJSON = "{}"
	}
	environmentID = strings.TrimSpace(environmentID)
	actor = strings.TrimSpace(actor)
	id := uuid.NewString()
	db.auditMu.Lock()
	defer db.auditMu.Unlock()
	prev := ""
	_ = e.QueryRow(`SELECT COALESCE(hash,'') FROM environment_audit_events WHERE environment_id=? ORDER BY created_at DESC, id DESC LIMIT 1`, environmentID).Scan(&prev)
	sum := sha256.Sum256([]byte(prev + canonicalAuditEvent(id, environmentID, actor, eventType, subject, detailJSON, at)))
	_, err := e.Exec(`INSERT INTO environment_audit_events (id, environment_id, actor, event_type, subject, detail_json, created_at, prev_hash, hash)
		VALUES (?,?,?,?,?,?,?,?,?)`, id, environmentID, actor, eventType, subject, detailJSON, at, prev, hex.EncodeToString(sum[:]))
	return err
}

// backfillEnvironmentAuditChain links legacy rows that predate hash chaining.
// Existing non-empty hashes are left untouched, so the backfill is idempotent.
func (db *DB) backfillEnvironmentAuditChain() error {
	rows, err := db.Query(`SELECT environment_id FROM environment_audit_events WHERE COALESCE(hash,'') = '' GROUP BY environment_id`)
	if err != nil {
		return err
	}
	var envs []string
	for rows.Next() {
		var env string
		if rows.Scan(&env) == nil {
			envs = append(envs, env)
		}
	}
	rows.Close()
	for _, env := range envs {
		if err := db.backfillEnvironmentAuditChainFor(env); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) backfillEnvironmentAuditChainFor(environmentID string) error {
	db.auditMu.Lock()
	defer db.auditMu.Unlock()
	rows, err := db.Query(`SELECT id, actor, event_type, subject, detail_json, created_at FROM environment_audit_events
		WHERE environment_id=? ORDER BY created_at, id`, environmentID)
	if err != nil {
		return err
	}
	type legacy struct {
		id, actor, typ, subject, detail string
		at                              time.Time
	}
	var items []legacy
	for rows.Next() {
		var l legacy
		var at string
		if err := rows.Scan(&l.id, &l.actor, &l.typ, &l.subject, &l.detail, &at); err != nil {
			rows.Close()
			return err
		}
		l.at, _ = parseActivityTime(at)
		items = append(items, l)
	}
	rows.Close()
	prev := ""
	for _, l := range items {
		sum := sha256.Sum256([]byte(prev + canonicalAuditEvent(l.id, environmentID, l.actor, l.typ, l.subject, l.detail, l.at)))
		h := hex.EncodeToString(sum[:])
		if _, err := db.Exec(`UPDATE environment_audit_events SET prev_hash=?, hash=? WHERE id=?`, prev, h, l.id); err != nil {
			return err
		}
		prev = h
	}
	return nil
}

// VerifyEnvironmentAudit recomputes the hash chain. It returns ok=false and the
// first offending event ID when a row is missing, reordered or modified.
func (db *DB) VerifyEnvironmentAudit(environmentID string) (bool, string, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return false, "", errors.New("environment_id is required")
	}
	rows, err := db.Query(`SELECT id, actor, event_type, subject, detail_json, created_at, prev_hash, hash
		FROM environment_audit_events WHERE environment_id=? ORDER BY created_at, id`, environmentID)
	if err != nil {
		return false, "", err
	}
	defer rows.Close()
	prev := ""
	for rows.Next() {
		var id, actor, typ, subject, detail, at, gotPrev, gotHash string
		if err := rows.Scan(&id, &actor, &typ, &subject, &detail, &at, &gotPrev, &gotHash); err != nil {
			return false, "", err
		}
		t, _ := parseActivityTime(at)
		sum := sha256.Sum256([]byte(prev + canonicalAuditEvent(id, environmentID, actor, typ, subject, detail, t)))
		if gotPrev != prev || gotHash != hex.EncodeToString(sum[:]) {
			return false, id, nil
		}
		prev = gotHash
	}
	return true, "", rows.Err()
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
	rows, err := db.Query(`SELECT id, environment_id, actor, event_type, subject, detail_json, created_at, COALESCE(prev_hash,''), COALESCE(hash,'')
		FROM environment_audit_events WHERE environment_id = ? ORDER BY created_at DESC LIMIT ?`, environmentID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EnvironmentAuditEvent
	for rows.Next() {
		e := &EnvironmentAuditEvent{}
		var created string
		if err := rows.Scan(&e.ID, &e.EnvironmentID, &e.Actor, &e.EventType, &e.Subject, &e.DetailJSON, &created, &e.PrevHash, &e.Hash); err != nil {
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
