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

// Work Memory: durable objectives and work items owned by an environment.
// Conversations and agents are workers; the work outlives them.
const (
	ObjectiveStatusProposed  = "proposed"
	ObjectiveStatusActive    = "active"
	ObjectiveStatusBlocked   = "blocked"
	ObjectiveStatusAchieved  = "achieved"
	ObjectiveStatusAbandoned = "abandoned"

	WorkStatusOpen      = "open"
	WorkStatusClaimed   = "claimed"
	WorkStatusBlocked   = "blocked"
	WorkStatusDone      = "done"
	WorkStatusCancelled = "cancelled"

	WorkKindInvestigation = "investigation"
	WorkKindVerification  = "verification"
	WorkKindRemediation   = "remediation"
	WorkKindReporting     = "reporting"
	WorkKindGeneric       = "generic"

	WorkOutcomeCompleted   = "completed"
	WorkOutcomePartial     = "partial"
	WorkOutcomeBlocked     = "blocked"
	WorkOutcomeInconclusive = "inconclusive"
	WorkOutcomeFailed      = "failed"

	DefaultWorkLease = 30 * time.Minute
	MaxWorkLease     = 24 * time.Hour
)

var (
	ErrWorkItemNotFound     = errors.New("environment work item not found")
	ErrObjectiveNotFound    = errors.New("environment objective not found")
	ErrWorkItemNotReady     = errors.New("work item dependencies are not satisfied")
	ErrWorkItemLeased       = errors.New("work item is claimed by another worker")
	ErrWorkItemWrongClaimer = errors.New("work item is claimed by a different worker")
	ErrWorkItemInvalidState = errors.New("work item state does not allow this operation")
)

type EnvironmentObjective struct {
	ID                 string     `json:"id"`
	EnvironmentID      string     `json:"environment_id"`
	Title              string     `json:"title"`
	Description        string     `json:"description,omitempty"`
	Status             string     `json:"status"`
	Priority           int        `json:"priority"`
	AcceptanceCriteria []string   `json:"acceptance_criteria,omitempty"`
	CreatedBy          string     `json:"created_by,omitempty"`
	ConversationID     string     `json:"conversation_id,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	ClosedAt           *time.Time `json:"closed_at,omitempty"`
	Version            int        `json:"version"`
}

type WorkStage struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

type EnvironmentWorkItem struct {
	ID                      string     `json:"id"`
	EnvironmentID           string     `json:"environment_id"`
	ObjectiveID             string     `json:"objective_id,omitempty"`
	ParentID                string     `json:"parent_id,omitempty"`
	InvestigationID         string     `json:"investigation_id,omitempty"`
	Title                   string     `json:"title"`
	Description             string     `json:"description,omitempty"`
	Kind                    string     `json:"kind"`
	Status                  string     `json:"status"`
	Outcome                 string     `json:"outcome,omitempty"`
	Priority                int        `json:"priority"`
	BlockedReason           string     `json:"blocked_reason,omitempty"`
	ResultSummary           string     `json:"result_summary,omitempty"`
	AcceptanceCriteria      []string   `json:"acceptance_criteria,omitempty"`
	Stages                  []WorkStage `json:"stages,omitempty"`
	ClaimedBy               string     `json:"claimed_by,omitempty"`
	ClaimedByConversation   string     `json:"claimed_by_conversation,omitempty"`
	ClaimedByRun            string     `json:"claimed_by_run,omitempty"`
	ClaimGeneration         int        `json:"claim_generation"`
	LeaseExpiresAt          *time.Time `json:"lease_expires_at,omitempty"`
	ClaimCount              int        `json:"claim_count"`
	CreatedBy               string     `json:"created_by,omitempty"`
	CreatedFromConversation string     `json:"created_from_conversation,omitempty"`
	Dependencies            []string   `json:"dependencies,omitempty"`
	Ready                   bool       `json:"ready"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
	ClosedAt                *time.Time `json:"closed_at,omitempty"`
	Version                 int        `json:"version"`
}

// EnvironmentWorkEvent is one durable step in a work item's lifecycle. It is
// how a new conversation reconstructs what was attempted, by whom, and why it
// stopped.
type EnvironmentWorkEvent struct {
	ID             string    `json:"id"`
	EnvironmentID  string    `json:"environment_id"`
	WorkItemID     string    `json:"work_item_id,omitempty"`
	ObjectiveID    string    `json:"objective_id,omitempty"`
	EventType      string    `json:"event_type"`
	Actor          string    `json:"actor,omitempty"`
	ConversationID string    `json:"conversation_id,omitempty"`
	DetailJSON     string    `json:"detail_json,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

func (db *DB) initEnvironmentWork() error {
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS environment_objectives (
			id TEXT PRIMARY KEY,
			environment_id TEXT NOT NULL,
			title TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'proposed',
			priority INTEGER NOT NULL DEFAULT 0,
			acceptance_criteria TEXT NOT NULL DEFAULT '[]',
			created_by TEXT NOT NULL DEFAULT '',
			conversation_id TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			closed_at DATETIME,
			version INTEGER NOT NULL DEFAULT 1)`,
		`CREATE INDEX IF NOT EXISTS idx_environment_objectives_env ON environment_objectives(environment_id, status, priority)`,
		`CREATE TABLE IF NOT EXISTS environment_work_items (
			id TEXT PRIMARY KEY,
			environment_id TEXT NOT NULL,
			objective_id TEXT NOT NULL DEFAULT '',
			parent_id TEXT NOT NULL DEFAULT '',
			investigation_id TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'generic',
			status TEXT NOT NULL DEFAULT 'open',
			priority INTEGER NOT NULL DEFAULT 0,
			blocked_reason TEXT NOT NULL DEFAULT '',
			result_summary TEXT NOT NULL DEFAULT '',
			acceptance_criteria TEXT NOT NULL DEFAULT '[]',
			claimed_by TEXT NOT NULL DEFAULT '',
			claimed_by_conversation TEXT NOT NULL DEFAULT '',
			lease_expires_at DATETIME,
			claim_count INTEGER NOT NULL DEFAULT 0,
			created_by TEXT NOT NULL DEFAULT '',
			created_from_conversation TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			closed_at DATETIME,
			version INTEGER NOT NULL DEFAULT 1)`,
		`CREATE INDEX IF NOT EXISTS idx_environment_work_env ON environment_work_items(environment_id, status, priority, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_environment_work_objective ON environment_work_items(objective_id)`,
		`CREATE TABLE IF NOT EXISTS environment_work_dependencies (
			environment_id TEXT NOT NULL,
			work_item_id TEXT NOT NULL,
			depends_on_id TEXT NOT NULL,
			created_at DATETIME NOT NULL,
			PRIMARY KEY (work_item_id, depends_on_id))`,
		`CREATE INDEX IF NOT EXISTS idx_environment_work_deps ON environment_work_dependencies(environment_id, depends_on_id)`,
		`CREATE TABLE IF NOT EXISTS environment_work_events (
			id TEXT PRIMARY KEY,
			environment_id TEXT NOT NULL,
			work_item_id TEXT NOT NULL DEFAULT '',
			objective_id TEXT NOT NULL DEFAULT '',
			event_type TEXT NOT NULL,
			actor TEXT NOT NULL DEFAULT '',
			conversation_id TEXT NOT NULL DEFAULT '',
			detail_json TEXT NOT NULL DEFAULT '{}',
			created_at DATETIME NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_environment_work_events ON environment_work_events(environment_id, created_at)`,

		// Run-scoped claims and execution provenance (P1 hardening).
		`ALTER TABLE environment_work_items ADD COLUMN claimed_by_run TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environment_work_items ADD COLUMN claim_generation INTEGER NOT NULL DEFAULT 0`,

		// Execution outcome classification and methodology stage tracking.
		`ALTER TABLE environment_work_items ADD COLUMN outcome TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE environment_work_items ADD COLUMN stages_json TEXT NOT NULL DEFAULT '[]'`,

		`CREATE TABLE IF NOT EXISTS environment_work_executions (
			environment_id TEXT NOT NULL,
			work_item_id TEXT NOT NULL,
			execution_id TEXT NOT NULL,
			claim_generation INTEGER NOT NULL DEFAULT 0,
			linked_at DATETIME NOT NULL,
			PRIMARY KEY (work_item_id, execution_id))`,
		`CREATE INDEX IF NOT EXISTS idx_work_exec_env ON environment_work_executions(environment_id, work_item_id)`,
		`CREATE INDEX IF NOT EXISTS idx_work_exec_exec ON environment_work_executions(execution_id)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			if strings.Contains(err.Error(), "already exists") {
				continue
			}
			return err
		}
	}
	return nil
}

const objectiveColumns = `id, environment_id, title, description, status, priority, acceptance_criteria,
	created_by, conversation_id, created_at, updated_at, closed_at, version`

func scanObjective(r rowScanner) (*EnvironmentObjective, error) {
	o := &EnvironmentObjective{}
	var criteria, created, updated string
	var closed sql.NullString
	if err := r.Scan(&o.ID, &o.EnvironmentID, &o.Title, &o.Description, &o.Status, &o.Priority, &criteria,
		&o.CreatedBy, &o.ConversationID, &created, &updated, &closed, &o.Version); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(criteria), &o.AcceptanceCriteria)
	o.CreatedAt, _ = parseActivityTime(created)
	o.UpdatedAt, _ = parseActivityTime(updated)
	if t, err := parseActivityTime(closed.String); err == nil && !t.IsZero() {
		o.ClosedAt = &t
	}
	return o, nil
}

func validObjectiveStatus(status string) bool {
	switch status {
	case ObjectiveStatusProposed, ObjectiveStatusActive, ObjectiveStatusBlocked, ObjectiveStatusAchieved, ObjectiveStatusAbandoned:
		return true
	}
	return false
}

func validWorkStatus(status string) bool {
	switch status {
	case WorkStatusOpen, WorkStatusClaimed, WorkStatusBlocked, WorkStatusDone, WorkStatusCancelled:
		return true
	}
	return false
}

func validWorkKind(kind string) bool {
	switch kind {
	case WorkKindInvestigation, WorkKindVerification, WorkKindRemediation, WorkKindReporting, WorkKindGeneric:
		return true
	}
	return false
}

type CreateObjectiveInput struct {
	Title              string
	Description        string
	Status             string
	Priority           int
	AcceptanceCriteria []string
	ConversationID     string
}

// CreateEnvironmentObjective records a durable goal. It is environment-owned;
// the creating conversation is provenance only.
func (db *DB) CreateEnvironmentObjective(environmentID string, in CreateObjectiveInput, actor string) (*EnvironmentObjective, error) {
	environmentID = strings.TrimSpace(environmentID)
	title := strings.TrimSpace(in.Title)
	if environmentID == "" || title == "" {
		return nil, errors.New("environment_id and title are required")
	}
	if _, err := db.GetEnvironment(environmentID); err != nil {
		return nil, err
	}
	status := strings.ToLower(strings.TrimSpace(in.Status))
	if status == "" {
		status = ObjectiveStatusActive
	}
	if !validObjectiveStatus(status) {
		return nil, errors.New("invalid objective status")
	}
	now := time.Now().UTC()
	o := &EnvironmentObjective{
		ID: uuid.NewString(), EnvironmentID: environmentID, Title: title, Description: strings.TrimSpace(in.Description),
		Status: status, Priority: in.Priority, AcceptanceCriteria: cleanDependencies(in.AcceptanceCriteria),
		CreatedBy: strings.TrimSpace(actor), ConversationID: strings.TrimSpace(in.ConversationID), CreatedAt: now, UpdatedAt: now, Version: 1,
	}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO environment_objectives
		(id, environment_id, title, description, status, priority, acceptance_criteria, created_by, conversation_id, created_at, updated_at, version)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,1)`,
		o.ID, o.EnvironmentID, o.Title, o.Description, o.Status, o.Priority, mustMarshalString(o.AcceptanceCriteria),
		o.CreatedBy, o.ConversationID, now, now); err != nil {
		return nil, err
	}
	if err := db.insertWorkEvent(tx, environmentID, "", o.ID, "objective.created", actor, in.ConversationID, map[string]string{"title": o.Title}, now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return o, nil
}

// EnsureObjectiveForConversation returns the active objective that was created
// for this conversation, or creates one if none exists. It is idempotent:
// concurrent calls with the same (environmentID, conversationID) return the
// same objective. This is the automatic initialization path — the transition
// from "conversation started" to "durable objective exists".
func (db *DB) EnsureObjectiveForConversation(environmentID, conversationID, title, description, actor string) (*EnvironmentObjective, bool, error) {
	environmentID = strings.TrimSpace(environmentID)
	conversationID = strings.TrimSpace(conversationID)
	if environmentID == "" || conversationID == "" {
		return nil, false, errors.New("environment_id and conversation_id are required")
	}
	existing, err := db.activeObjectiveForConversation(environmentID, conversationID)
	if err == nil && existing != nil {
		return existing, false, nil
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = "Investigation"
	}
	obj, err := db.CreateEnvironmentObjective(environmentID, CreateObjectiveInput{
		Title:          title,
		Description:    strings.TrimSpace(description),
		Status:         ObjectiveStatusActive,
		ConversationID: conversationID,
	}, actor)
	if err != nil {
		return nil, false, err
	}
	return obj, true, nil
}

// activeObjectiveForConversation returns the most recent active/proposed
// objective created from a specific conversation.
func (db *DB) activeObjectiveForConversation(environmentID, conversationID string) (*EnvironmentObjective, error) {
	return scanObjective(db.QueryRow(`SELECT `+objectiveColumns+` FROM environment_objectives
		WHERE environment_id = ? AND conversation_id = ? AND status IN (?, ?)
		ORDER BY created_at DESC LIMIT 1`,
		environmentID, conversationID, ObjectiveStatusActive, ObjectiveStatusProposed))
}

// GetEnvironmentObjective returns one objective.
func (db *DB) GetEnvironmentObjective(environmentID, objectiveID string) (*EnvironmentObjective, error) {
	o, err := scanObjective(db.QueryRow(`SELECT `+objectiveColumns+` FROM environment_objectives WHERE environment_id=? AND id=?`,
		strings.TrimSpace(environmentID), strings.TrimSpace(objectiveID)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrObjectiveNotFound
	}
	return o, err
}

// ListEnvironmentObjectives returns objectives, open first.
func (db *DB) ListEnvironmentObjectives(environmentID, status string, limit int) ([]*EnvironmentObjective, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	query := `SELECT ` + objectiveColumns + ` FROM environment_objectives WHERE environment_id=?`
	args := []interface{}{strings.TrimSpace(environmentID)}
	if s := strings.ToLower(strings.TrimSpace(status)); s != "" {
		query += ` AND status=?`
		args = append(args, s)
	}
	query += ` ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'blocked' THEN 1 WHEN 'proposed' THEN 2 ELSE 3 END,
		priority DESC, created_at ASC LIMIT ?`
	args = append(args, limit)
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*EnvironmentObjective{}
	for rows.Next() {
		o, err := scanObjective(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// UpdateEnvironmentObjective changes status or text with optimistic versioning.
func (db *DB) UpdateEnvironmentObjective(environmentID, objectiveID, status, title, description string, priority *int, expectedVersion int, actor, conversationID string) (*EnvironmentObjective, error) {
	current, err := db.GetEnvironmentObjective(environmentID, objectiveID)
	if err != nil {
		return nil, err
	}
	if expectedVersion > 0 && current.Version != expectedVersion {
		return nil, fmt.Errorf("objective version conflict: have %d, want %d", current.Version, expectedVersion)
	}
	nextStatus := current.Status
	if s := strings.ToLower(strings.TrimSpace(status)); s != "" {
		if !validObjectiveStatus(s) {
			return nil, errors.New("invalid objective status")
		}
		nextStatus = s
	}
	nextTitle := firstCapabilityValue(title, current.Title)
	nextDescription := current.Description
	if description != "" {
		nextDescription = strings.TrimSpace(description)
	}
	nextPriority := current.Priority
	if priority != nil {
		nextPriority = *priority
	}
	now := time.Now().UTC()
	var closed interface{}
	if nextStatus == ObjectiveStatusAchieved || nextStatus == ObjectiveStatusAbandoned {
		closed = now
	}
	res, err := db.Exec(`UPDATE environment_objectives SET status=?, title=?, description=?, priority=?, closed_at=?, version=version+1, updated_at=?
		WHERE environment_id=? AND id=? AND version=?`,
		nextStatus, nextTitle, nextDescription, nextPriority, closed, now, environmentID, objectiveID, current.Version)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, fmt.Errorf("objective version conflict")
	}
	_ = db.insertWorkEvent(db, environmentID, "", objectiveID, "objective.updated", actor, conversationID,
		map[string]string{"status": nextStatus}, now)
	return db.GetEnvironmentObjective(environmentID, objectiveID)
}

type CreateWorkItemInput struct {
	ObjectiveID        string
	ParentID           string
	InvestigationID    string
	Title              string
	Description        string
	Kind               string
	Priority           int
	AcceptanceCriteria []string
	Stages             []WorkStage
	Dependencies       []string
}

// CreateEnvironmentWorkItem adds durable work. Dependencies must exist in the
// same environment.
func (db *DB) CreateEnvironmentWorkItem(environmentID string, in CreateWorkItemInput, actor, conversationID string) (*EnvironmentWorkItem, error) {
	environmentID = strings.TrimSpace(environmentID)
	title := strings.TrimSpace(in.Title)
	if environmentID == "" || title == "" {
		return nil, errors.New("environment_id and title are required")
	}
	if _, err := db.GetEnvironment(environmentID); err != nil {
		return nil, err
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = WorkKindGeneric
	}
	if !validWorkKind(kind) {
		return nil, errors.New("invalid work kind")
	}
	deps := cleanDependencies(in.Dependencies)
	for _, dep := range deps {
		if dep == "" {
			continue
		}
		if _, err := db.GetEnvironmentWorkItem(environmentID, dep); err != nil {
			return nil, fmt.Errorf("dependency %s: %w", dep, err)
		}
	}
	now := time.Now().UTC()
	stages := in.Stages
	if stages == nil {
		stages = []WorkStage{}
	}
	for i := range stages {
		if stages[i].Status == "" {
			stages[i].Status = "not_started"
		}
	}
	item := &EnvironmentWorkItem{
		ID: uuid.NewString(), EnvironmentID: environmentID, ObjectiveID: strings.TrimSpace(in.ObjectiveID),
		ParentID: strings.TrimSpace(in.ParentID), InvestigationID: strings.TrimSpace(in.InvestigationID),
		Title: title, Description: strings.TrimSpace(in.Description), Kind: kind, Status: WorkStatusOpen,
		Priority: in.Priority, AcceptanceCriteria: cleanDependencies(in.AcceptanceCriteria),
		Stages: stages,
		CreatedBy: strings.TrimSpace(actor), CreatedFromConversation: strings.TrimSpace(conversationID),
		Dependencies: deps, CreatedAt: now, UpdatedAt: now, Version: 1,
	}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if item.ObjectiveID != "" {
		if _, err := scanObjective(tx.QueryRow(`SELECT `+objectiveColumns+` FROM environment_objectives WHERE environment_id=? AND id=?`,
			environmentID, item.ObjectiveID)); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrObjectiveNotFound, err)
		}
	}
	if item.ParentID != "" {
		if _, err := db.GetEnvironmentWorkItem(environmentID, item.ParentID); err != nil {
			return nil, fmt.Errorf("parent: %w", err)
		}
	}
	if _, err := tx.Exec(`INSERT INTO environment_work_items
		(id, environment_id, objective_id, parent_id, investigation_id, title, description, kind, status, priority,
			acceptance_criteria, stages_json, created_by, created_from_conversation, created_at, updated_at, version)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)`,
		item.ID, item.EnvironmentID, item.ObjectiveID, item.ParentID, item.InvestigationID, item.Title, item.Description,
		item.Kind, item.Status, item.Priority, mustMarshalString(item.AcceptanceCriteria), mustMarshalString(item.Stages),
		item.CreatedBy, item.CreatedFromConversation, now, now); err != nil {
		return nil, err
	}
	for _, dep := range deps {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO environment_work_dependencies (environment_id, work_item_id, depends_on_id, created_at) VALUES (?,?,?,?)`,
			environmentID, item.ID, dep, now); err != nil {
			return nil, err
		}
	}
	if err := db.insertWorkEvent(tx, environmentID, item.ID, item.ObjectiveID, "work.created", actor, conversationID,
		map[string]string{"title": item.Title, "kind": item.Kind}, now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	item.Ready = db.dependenciesSatisfied(environmentID, deps)
	return item, nil
}

const workItemColumns = `id, environment_id, objective_id, parent_id, investigation_id, title, description, kind, status, outcome, priority,
	blocked_reason, result_summary, acceptance_criteria, stages_json, claimed_by, claimed_by_conversation, claimed_by_run, claim_generation,
	lease_expires_at, claim_count,
	created_by, created_from_conversation, created_at, updated_at, closed_at, version`

func scanWorkItem(r rowScanner) (*EnvironmentWorkItem, error) {
	w := &EnvironmentWorkItem{}
	var criteria, stagesJSON, created, updated string
	var lease, closed sql.NullString
	if err := r.Scan(&w.ID, &w.EnvironmentID, &w.ObjectiveID, &w.ParentID, &w.InvestigationID, &w.Title, &w.Description,
		&w.Kind, &w.Status, &w.Outcome, &w.Priority, &w.BlockedReason, &w.ResultSummary, &criteria, &stagesJSON, &w.ClaimedBy,
		&w.ClaimedByConversation, &w.ClaimedByRun, &w.ClaimGeneration, &lease, &w.ClaimCount, &w.CreatedBy, &w.CreatedFromConversation,
		&created, &updated, &closed, &w.Version); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(criteria), &w.AcceptanceCriteria)
	_ = json.Unmarshal([]byte(stagesJSON), &w.Stages)
	if t, err := parseActivityTime(lease.String); err == nil && !t.IsZero() {
		w.LeaseExpiresAt = &t
	}
	w.CreatedAt, _ = parseActivityTime(created)
	w.UpdatedAt, _ = parseActivityTime(updated)
	if t, err := parseActivityTime(closed.String); err == nil && !t.IsZero() {
		w.ClosedAt = &t
	}
	return w, nil
}

func (db *DB) loadWorkDependencies(item *EnvironmentWorkItem) error {
	if item == nil {
		return nil
	}
	rows, err := db.Query(`SELECT depends_on_id FROM environment_work_dependencies WHERE environment_id=? AND work_item_id=? ORDER BY created_at`,
		item.EnvironmentID, item.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	item.Dependencies = nil
	for rows.Next() {
		var dep string
		if err := rows.Scan(&dep); err != nil {
			return err
		}
		item.Dependencies = append(item.Dependencies, dep)
	}
	return rows.Err()
}

// GetEnvironmentWorkItem returns one work item with its dependencies.
func (db *DB) GetEnvironmentWorkItem(environmentID, workItemID string) (*EnvironmentWorkItem, error) {
	w, err := scanWorkItem(db.QueryRow(`SELECT `+workItemColumns+` FROM environment_work_items WHERE environment_id=? AND id=?`,
		strings.TrimSpace(environmentID), strings.TrimSpace(workItemID)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrWorkItemNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := db.loadWorkDependencies(w); err != nil {
		return nil, err
	}
	w.Ready = db.workItemReady(w)
	return w, nil
}

func (db *DB) dependenciesSatisfied(environmentID string, deps []string) bool {
	for _, dep := range deps {
		var status string
		if err := db.QueryRow(`SELECT status FROM environment_work_items WHERE environment_id=? AND id=?`, environmentID, dep).Scan(&status); err != nil {
			return false
		}
		if status != WorkStatusDone && status != WorkStatusCancelled {
			return false
		}
	}
	return true
}

func (db *DB) workItemReady(item *EnvironmentWorkItem) bool {
	if item.Status != WorkStatusOpen && item.Status != WorkStatusClaimed {
		return false
	}
	return db.dependenciesSatisfied(item.EnvironmentID, item.Dependencies)
}

// WorkItemFilter selects work for listing.
type WorkItemFilter struct {
	Status        []string
	ObjectiveID   string
	Kind          string
	ReadyOnly     bool
	IncludeClosed bool
	Limit         int
}

// ListEnvironmentWorkItems returns work items, ready and high-priority first.
// Expired leases are reclaimed first so a crashed worker never blocks the queue.
func (db *DB) ListEnvironmentWorkItems(environmentID string, filter WorkItemFilter, actor, conversationID string) ([]*EnvironmentWorkItem, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	if err := db.ReclaimExpiredWorkItems(environmentID, actor, conversationID); err != nil {
		return nil, err
	}
	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	query := `SELECT ` + workItemColumns + ` FROM environment_work_items WHERE environment_id=?`
	args := []interface{}{environmentID}
	if len(filter.Status) > 0 {
		query += ` AND status IN (` + placeholders(len(filter.Status)) + `)`
		for _, s := range filter.Status {
			args = append(args, s)
		}
	} else if !filter.IncludeClosed {
		query += ` AND status NOT IN ('done','cancelled')`
	}
	if filter.ObjectiveID != "" {
		query += ` AND objective_id=?`
		args = append(args, filter.ObjectiveID)
	}
	if filter.Kind != "" {
		query += ` AND kind=?`
		args = append(args, filter.Kind)
	}
	query += ` ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'claimed' THEN 1 WHEN 'blocked' THEN 2 WHEN 'done' THEN 3 ELSE 4 END,
		priority DESC, created_at ASC LIMIT ?`
	args = append(args, limit)
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*EnvironmentWorkItem{}
	for rows.Next() {
		w, err := scanWorkItem(rows)
		if err != nil {
			return nil, err
		}
		if err := db.loadWorkDependencies(w); err != nil {
			return nil, err
		}
		w.Ready = db.workItemReady(w)
		if filter.ReadyOnly && !w.Ready {
			continue
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	parts := make([]string, n)
	for i := range parts {
		parts[i] = "?"
	}
	return strings.Join(parts, ",")
}

// ReclaimExpiredWorkItems returns crashed workers' claims to the open queue.
func (db *DB) ReclaimExpiredWorkItems(environmentID, actor, conversationID string) error {
	_, err := db.reclaimExpiredWorkItems(environmentID, actor, conversationID)
	return err
}

func (db *DB) reclaimExpiredWorkItems(environmentID, actor, conversationID string) (int, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return 0, nil
	}
	now := time.Now().UTC()
	deadline := formatSQLiteUTC(now)
	rows, err := db.Query(`SELECT id, objective_id, claimed_by, claimed_by_conversation FROM environment_work_items
		WHERE environment_id=? AND status='claimed' AND lease_expires_at IS NOT NULL AND lease_expires_at < ?`,
		environmentID, deadline)
	if err != nil {
		return 0, err
	}
	type expired struct{ id, objectiveID, claimedBy, chat string }
	var list []expired
	for rows.Next() {
		var e expired
		if err := rows.Scan(&e.id, &e.objectiveID, &e.claimedBy, &e.chat); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	reclaimed := 0
	for _, e := range list {
		res, err := db.Exec(`UPDATE environment_work_items SET status='open', claimed_by='', claimed_by_conversation='',
			claimed_by_run='', lease_expires_at=NULL, updated_at=?, version=version+1
			WHERE environment_id=? AND id=? AND status='claimed' AND lease_expires_at < ?`,
			now, environmentID, e.id, deadline)
		if err != nil {
			return reclaimed, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			reclaimed++
			_ = db.insertWorkEvent(db, environmentID, e.id, e.objectiveID, "work.lease_expired", actor, conversationID,
				map[string]string{"previous_worker": e.claimedBy, "previous_conversation": e.chat}, now)
		}
	}
	return reclaimed, nil
}

// SweepExpiredWorkItems reclaims expired leases in every environment and returns
// how many items were returned to their queues. It is the background equivalent
// of the reclaim performed on read; both use the same conditional update, so a
// sweep racing a claim cannot reclaim a live lease.
func (db *DB) SweepExpiredWorkItems() (int, error) {
	rows, err := db.Query(`SELECT DISTINCT environment_id FROM environment_work_items
		WHERE status='claimed' AND lease_expires_at IS NOT NULL AND lease_expires_at < ?`, formatSQLiteUTC(time.Now().UTC()))
	if err != nil {
		return 0, err
	}
	var environments []string
	for rows.Next() {
		var environmentID string
		if err := rows.Scan(&environmentID); err != nil {
			rows.Close()
			return 0, err
		}
		environments = append(environments, environmentID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	total := 0
	for _, environmentID := range environments {
		n, err := db.reclaimExpiredWorkItems(environmentID, "system:lease-sweeper", "")
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// ClaimEnvironmentWorkItem atomically claims a ready item for one worker and
// conversation with a lease. The runID binds this claim to a specific run so
// that auto-release on termination only affects the run that actually holds it.
func (db *DB) ClaimEnvironmentWorkItem(environmentID, workItemID, actor, conversationID, runID string, lease time.Duration) (*EnvironmentWorkItem, error) {
	if lease <= 0 {
		lease = DefaultWorkLease
	}
	if lease > MaxWorkLease {
		lease = MaxWorkLease
	}
	environmentID = strings.TrimSpace(environmentID)
	workItemID = strings.TrimSpace(workItemID)
	if err := db.ReclaimExpiredWorkItems(environmentID, actor, conversationID); err != nil {
		return nil, err
	}
	item, err := db.GetEnvironmentWorkItem(environmentID, workItemID)
	if err != nil {
		return nil, err
	}
	if item.Status != WorkStatusOpen {
		switch item.Status {
		case WorkStatusClaimed:
			return nil, fmt.Errorf("%w: %s", ErrWorkItemLeased, item.ClaimedBy)
		case WorkStatusBlocked:
			return nil, fmt.Errorf("%w: item is blocked", ErrWorkItemInvalidState)
		case WorkStatusDone, WorkStatusCancelled:
			return nil, fmt.Errorf("%w: item is %s", ErrWorkItemInvalidState, item.Status)
		}
	}
	if !db.dependenciesSatisfied(environmentID, item.Dependencies) {
		return nil, ErrWorkItemNotReady
	}
	now := time.Now().UTC()
	expires := now.Add(lease)
	newGen := item.ClaimGeneration + 1
	res, err := db.Exec(`UPDATE environment_work_items SET status='claimed', claimed_by=?, claimed_by_conversation=?,
		claimed_by_run=?, claim_generation=?, lease_expires_at=?, claim_count=claim_count+1, updated_at=?, version=version+1
		WHERE environment_id=? AND id=? AND status='open'`,
		strings.TrimSpace(actor), strings.TrimSpace(conversationID), strings.TrimSpace(runID),
		newGen, formatSQLiteUTC(expires), now, environmentID, workItemID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrWorkItemLeased
	}
	_ = db.insertWorkEvent(db, environmentID, workItemID, item.ObjectiveID, "work.claimed", actor, conversationID,
		map[string]interface{}{"lease_seconds": fmt.Sprint(int(lease.Seconds())), "run_id": strings.TrimSpace(runID), "claim_generation": newGen}, now)
	claimed, err := db.GetEnvironmentWorkItem(environmentID, workItemID)
	if err != nil {
		return nil, err
	}
	claimed.Ready = false
	return claimed, nil
}

// HeartbeatEnvironmentWorkItem extends a live lease.
func (db *DB) HeartbeatEnvironmentWorkItem(environmentID, workItemID, actor, conversationID string, lease time.Duration) (*EnvironmentWorkItem, error) {
	item, err := db.GetEnvironmentWorkItem(environmentID, workItemID)
	if err != nil {
		return nil, err
	}
	if err := requireWorkClaim(item, actor, conversationID); err != nil {
		return nil, err
	}
	if lease <= 0 {
		lease = DefaultWorkLease
	}
	if lease > MaxWorkLease {
		lease = MaxWorkLease
	}
	now := time.Now().UTC()
	query := `UPDATE environment_work_items SET lease_expires_at=?, updated_at=? WHERE environment_id=? AND id=? AND status='claimed'`
	args := []interface{}{formatSQLiteUTC(now.Add(lease)), now, item.EnvironmentID, item.ID}
	if strings.TrimSpace(conversationID) != "" {
		query += ` AND claimed_by_conversation=?`
		args = append(args, strings.TrimSpace(conversationID))
	}
	if _, err := db.Exec(query, args...); err != nil {
		return nil, err
	}
	_ = db.insertWorkEvent(db, item.EnvironmentID, item.ID, item.ObjectiveID, "work.heartbeat", actor, conversationID,
		map[string]string{"lease_seconds": fmt.Sprint(int(lease.Seconds()))}, now)
	return db.GetEnvironmentWorkItem(item.EnvironmentID, item.ID)
}

// ReleaseEnvironmentWorkItem returns a claimed item to the queue.
func (db *DB) ReleaseEnvironmentWorkItem(environmentID, workItemID, actor, conversationID, reason string) (*EnvironmentWorkItem, error) {
	item, err := db.GetEnvironmentWorkItem(environmentID, workItemID)
	if err != nil {
		return nil, err
	}
	if err := requireWorkClaim(item, actor, conversationID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	query := `UPDATE environment_work_items SET status='open', claimed_by='', claimed_by_conversation='',
		claimed_by_run='', lease_expires_at=NULL, updated_at=?, version=version+1
		WHERE environment_id=? AND id=? AND status='claimed'`
	args := []interface{}{now, item.EnvironmentID, item.ID}
	if strings.TrimSpace(conversationID) != "" {
		query += ` AND claimed_by_conversation=?`
		args = append(args, strings.TrimSpace(conversationID))
	}
	res, err := db.Exec(query, args...)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrWorkItemWrongClaimer
	}
	_ = db.insertWorkEvent(db, item.EnvironmentID, item.ID, item.ObjectiveID, "work.released", actor, conversationID,
		map[string]string{"reason": reason}, now)
	return db.GetEnvironmentWorkItem(item.EnvironmentID, item.ID)
}

// validateEvidenceIDs filters evidence IDs to those that actually exist in the
// evidence table and belong to the given environment (or have no environment).
func (db *DB) validateEvidenceIDs(environmentID string, ids []string) []string {
	var valid []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		ev, err := db.GetEvidence(id)
		if err != nil {
			continue
		}
		if ev.EnvironmentID != "" && ev.EnvironmentID != environmentID {
			continue
		}
		valid = append(valid, id)
	}
	return valid
}

// classifyWorkOutcome determines the semantic result of a work item based on
// stage execution, acceptance criteria and validated evidence.
func classifyWorkOutcome(item *EnvironmentWorkItem, validEvidence []string) string {
	hasEvidence := len(validEvidence) > 0
	hasCriteria := len(item.AcceptanceCriteria) > 0

	if len(item.Stages) > 0 {
		executed, failed, skipped := 0, 0, 0
		for _, s := range item.Stages {
			switch s.Status {
			case "executed", "completed", "done", "passed":
				executed++
			case "failed", "error":
				failed++
			case "skipped":
				skipped++
			}
		}
		if failed > 0 {
			return WorkOutcomeFailed
		}
		actionable := len(item.Stages) - skipped
		if actionable > 0 && executed == 0 {
			return WorkOutcomeInconclusive
		}
		if actionable > 0 && executed < actionable {
			return WorkOutcomePartial
		}
	}

	if hasCriteria && !hasEvidence {
		return WorkOutcomeInconclusive
	}
	if !hasEvidence {
		return WorkOutcomePartial
	}
	return WorkOutcomeCompleted
}

// CompleteEnvironmentWorkItem records a durable result and closes the item.
// Lifecycle status is derived from the semantic outcome: blocked → status
// blocked; all others → status done.
func (db *DB) CompleteEnvironmentWorkItem(environmentID, workItemID, actor, conversationID, result string, evidenceIDs []string) (*EnvironmentWorkItem, error) {
	item, err := db.GetEnvironmentWorkItem(environmentID, workItemID)
	if err != nil {
		return nil, err
	}
	if err := requireWorkClaim(item, actor, conversationID); err != nil {
		return nil, err
	}

	validEvidence := db.validateEvidenceIDs(environmentID, evidenceIDs)
	outcome := classifyWorkOutcome(item, validEvidence)

	lifecycleStatus := WorkStatusDone
	if outcome == WorkOutcomeBlocked {
		lifecycleStatus = WorkStatusBlocked
	}

	now := time.Now().UTC()
	query := `UPDATE environment_work_items SET status=?, outcome=?, result_summary=?, closed_at=?, updated_at=?,
		version=version+1 WHERE environment_id=? AND id=? AND status='claimed'`
	args := []interface{}{lifecycleStatus, outcome, strings.TrimSpace(result), now, now, item.EnvironmentID, item.ID}
	if strings.TrimSpace(conversationID) != "" {
		query += ` AND claimed_by_conversation=?`
		args = append(args, strings.TrimSpace(conversationID))
	}
	res, err := db.Exec(query, args...)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrWorkItemWrongClaimer
	}
	eventName := "work.completed"
	if outcome == WorkOutcomeBlocked {
		eventName = "work.blocked"
	} else if outcome == WorkOutcomeFailed {
		eventName = "work.failed"
	}
	_ = db.insertWorkEvent(db, item.EnvironmentID, item.ID, item.ObjectiveID, eventName, actor, conversationID,
		map[string]interface{}{"result": strings.TrimSpace(result), "evidence_ids": cleanDependencies(validEvidence), "outcome": outcome}, now)
	return db.GetEnvironmentWorkItem(item.EnvironmentID, item.ID)
}

// UpdateWorkItemStage sets the status and optional reason for a named stage.
// Valid stage statuses: not_started, executed, blocked, failed, skipped, not_completed.
func (db *DB) UpdateWorkItemStage(environmentID, workItemID, actor, conversationID, stageName, stageStatus, reason string) (*EnvironmentWorkItem, error) {
	item, err := db.GetEnvironmentWorkItem(environmentID, workItemID)
	if err != nil {
		return nil, err
	}
	if item.Status == WorkStatusDone || item.Status == WorkStatusCancelled {
		return nil, fmt.Errorf("%w: item is %s", ErrWorkItemInvalidState, item.Status)
	}
	if item.Status == WorkStatusClaimed {
		if err := requireWorkClaim(item, actor, conversationID); err != nil {
			return nil, err
		}
	}
	stageName = strings.TrimSpace(stageName)
	stageStatus = strings.TrimSpace(stageStatus)
	if stageName == "" || stageStatus == "" {
		return nil, errors.New("stage name and status are required")
	}
	found := false
	for i := range item.Stages {
		if item.Stages[i].Name == stageName {
			item.Stages[i].Status = stageStatus
			item.Stages[i].Reason = strings.TrimSpace(reason)
			found = true
			break
		}
	}
	if !found {
		item.Stages = append(item.Stages, WorkStage{Name: stageName, Status: stageStatus, Reason: strings.TrimSpace(reason)})
	}
	now := time.Now().UTC()
	if _, err := db.Exec(`UPDATE environment_work_items SET stages_json=?, updated_at=?, version=version+1 WHERE environment_id=? AND id=?`,
		mustMarshalString(item.Stages), now, item.EnvironmentID, item.ID); err != nil {
		return nil, err
	}
	_ = db.insertWorkEvent(db, item.EnvironmentID, item.ID, item.ObjectiveID, "work.stage_updated", actor, conversationID,
		map[string]string{"stage": stageName, "status": stageStatus, "reason": strings.TrimSpace(reason)}, now)
	return db.GetEnvironmentWorkItem(item.EnvironmentID, item.ID)
}

// BlockEnvironmentWorkItem records why an item cannot proceed.
func (db *DB) BlockEnvironmentWorkItem(environmentID, workItemID, actor, conversationID, reason string) (*EnvironmentWorkItem, error) {
	item, err := db.GetEnvironmentWorkItem(environmentID, workItemID)
	if err != nil {
		return nil, err
	}
	if item.Status == WorkStatusDone || item.Status == WorkStatusCancelled {
		return nil, fmt.Errorf("%w: item is %s", ErrWorkItemInvalidState, item.Status)
	}
	if item.Status == WorkStatusClaimed {
		if err := requireWorkClaim(item, actor, conversationID); err != nil {
			return nil, err
		}
	}
	now := time.Now().UTC()
	if _, err := db.Exec(`UPDATE environment_work_items SET status='blocked', blocked_reason=?, claimed_by='',
		claimed_by_conversation='', claimed_by_run='', lease_expires_at=NULL, updated_at=?, version=version+1 WHERE environment_id=? AND id=?`,
		strings.TrimSpace(reason), now, item.EnvironmentID, item.ID); err != nil {
		return nil, err
	}
	_ = db.insertWorkEvent(db, item.EnvironmentID, item.ID, item.ObjectiveID, "work.blocked", actor, conversationID,
		map[string]string{"reason": reason}, now)
	return db.GetEnvironmentWorkItem(item.EnvironmentID, item.ID)
}

// UnblockEnvironmentWorkItem returns a blocked item to the queue.
func (db *DB) UnblockEnvironmentWorkItem(environmentID, workItemID, actor, conversationID, reason string) (*EnvironmentWorkItem, error) {
	item, err := db.GetEnvironmentWorkItem(environmentID, workItemID)
	if err != nil {
		return nil, err
	}
	if item.Status != WorkStatusBlocked {
		return nil, fmt.Errorf("%w: item is %s", ErrWorkItemInvalidState, item.Status)
	}
	now := time.Now().UTC()
	if _, err := db.Exec(`UPDATE environment_work_items SET status='open', blocked_reason='', updated_at=?, version=version+1
		WHERE environment_id=? AND id=? AND status='blocked'`, now, item.EnvironmentID, item.ID); err != nil {
		return nil, err
	}
	_ = db.insertWorkEvent(db, item.EnvironmentID, item.ID, item.ObjectiveID, "work.unblocked", actor, conversationID,
		map[string]string{"reason": reason}, now)
	return db.GetEnvironmentWorkItem(item.EnvironmentID, item.ID)
}

// CancelEnvironmentWorkItem abandons an item without a result.
func (db *DB) CancelEnvironmentWorkItem(environmentID, workItemID, actor, conversationID, reason string) (*EnvironmentWorkItem, error) {
	item, err := db.GetEnvironmentWorkItem(environmentID, workItemID)
	if err != nil {
		return nil, err
	}
	if item.Status == WorkStatusDone || item.Status == WorkStatusCancelled {
		return nil, fmt.Errorf("%w: item is %s", ErrWorkItemInvalidState, item.Status)
	}
	now := time.Now().UTC()
	if _, err := db.Exec(`UPDATE environment_work_items SET status='cancelled', closed_at=?, claimed_by='',
		claimed_by_conversation='', claimed_by_run='', lease_expires_at=NULL, updated_at=?, version=version+1 WHERE environment_id=? AND id=?`,
		now, now, item.EnvironmentID, item.ID); err != nil {
		return nil, err
	}
	_ = db.insertWorkEvent(db, item.EnvironmentID, item.ID, item.ObjectiveID, "work.cancelled", actor, conversationID,
		map[string]string{"reason": reason}, now)
	return db.GetEnvironmentWorkItem(item.EnvironmentID, item.ID)
}

func requireWorkClaim(item *EnvironmentWorkItem, actor, conversationID string) error {
	if item.Status != WorkStatusClaimed {
		return fmt.Errorf("%w: item is %s", ErrWorkItemInvalidState, item.Status)
	}
	if strings.TrimSpace(conversationID) != "" && item.ClaimedByConversation != "" && item.ClaimedByConversation != strings.TrimSpace(conversationID) {
		return fmt.Errorf("%w: %s", ErrWorkItemWrongClaimer, item.ClaimedByConversation)
	}
	if strings.TrimSpace(actor) != "" && item.ClaimedBy != "" && item.ClaimedBy != strings.TrimSpace(actor) {
		return fmt.Errorf("%w: %s", ErrWorkItemWrongClaimer, item.ClaimedBy)
	}
	return nil
}

func (db *DB) insertWorkEvent(e auditExecer, environmentID, workItemID, objectiveID, eventType, actor, conversationID string, detail interface{}, at time.Time) error {
	payload := "{}"
	if detail != nil {
		payload = mustMarshalString(detail)
	}
	_, err := e.Exec(`INSERT INTO environment_work_events (id, environment_id, work_item_id, objective_id, event_type, actor, conversation_id, detail_json, created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		uuid.NewString(), environmentID, workItemID, objectiveID, eventType, strings.TrimSpace(actor),
		strings.TrimSpace(conversationID), payload, at)
	return err
}

// RecordEnvironmentWorkEvent appends one agent-visible work event.
func (db *DB) RecordEnvironmentWorkEvent(environmentID, workItemID, objectiveID, eventType, actor, conversationID string, detail interface{}) error {
	return db.insertWorkEvent(db, strings.TrimSpace(environmentID), workItemID, objectiveID, eventType, actor, conversationID, detail, time.Now().UTC())
}

// ListEnvironmentWorkEvents returns the durable work timeline, newest first.
func (db *DB) ListEnvironmentWorkEvents(environmentID, workItemID string, limit int) ([]*EnvironmentWorkEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT id, environment_id, work_item_id, objective_id, event_type, actor, conversation_id, detail_json, created_at
		FROM environment_work_events WHERE environment_id=?`
	args := []interface{}{strings.TrimSpace(environmentID)}
	if workItemID != "" {
		query += ` AND work_item_id=?`
		args = append(args, workItemID)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*EnvironmentWorkEvent{}
	for rows.Next() {
		e := &EnvironmentWorkEvent{}
		var created string
		if err := rows.Scan(&e.ID, &e.EnvironmentID, &e.WorkItemID, &e.ObjectiveID, &e.EventType, &e.Actor,
			&e.ConversationID, &e.DetailJSON, &created); err != nil {
			return nil, err
		}
		e.CreatedAt, _ = parseActivityTime(created)
		out = append(out, e)
	}
	return out, rows.Err()
}

// WorkMemoryStats is the bounded work summary used by the environment view.
type WorkMemoryStats struct {
	OpenObjectives      int `json:"open_objectives"`
	OpenWorkItems       int `json:"open_work_items"`
	ReadyWorkItems      int `json:"ready_work_items"`
	ClaimedItems        int `json:"claimed_work_items"`
	BlockedItems        int `json:"blocked_work_items"`
	DoneWorkItems       int `json:"done_work_items"`
	CompletedOutcomes   int `json:"completed_outcomes"`
	PartialOutcomes     int `json:"partial_outcomes"`
	InconclusiveOutcomes int `json:"inconclusive_outcomes"`
	FailedOutcomes      int `json:"failed_outcomes"`
}

// EnvironmentWorkStats counts work by state.
func (db *DB) EnvironmentWorkStats(environmentID string) (WorkMemoryStats, error) {
	var s WorkMemoryStats
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return s, errors.New("environment_id is required")
	}
	_ = db.QueryRow(`SELECT COUNT(*) FROM environment_objectives WHERE environment_id=? AND status IN ('proposed','active','blocked')`, environmentID).Scan(&s.OpenObjectives)
	_ = db.QueryRow(`SELECT COUNT(*) FROM environment_work_items WHERE environment_id=? AND status IN ('open','claimed','blocked')`, environmentID).Scan(&s.OpenWorkItems)
	_ = db.QueryRow(`SELECT COUNT(*) FROM environment_work_items WHERE environment_id=? AND status='claimed'`, environmentID).Scan(&s.ClaimedItems)
	_ = db.QueryRow(`SELECT COUNT(*) FROM environment_work_items WHERE environment_id=? AND status='blocked'`, environmentID).Scan(&s.BlockedItems)
	_ = db.QueryRow(`SELECT COUNT(*) FROM environment_work_items WHERE environment_id=? AND status='done'`, environmentID).Scan(&s.DoneWorkItems)
	_ = db.QueryRow(`SELECT COUNT(*) FROM environment_work_items WHERE environment_id=? AND status='done' AND outcome='completed'`, environmentID).Scan(&s.CompletedOutcomes)
	_ = db.QueryRow(`SELECT COUNT(*) FROM environment_work_items WHERE environment_id=? AND status='done' AND outcome='partial'`, environmentID).Scan(&s.PartialOutcomes)
	_ = db.QueryRow(`SELECT COUNT(*) FROM environment_work_items WHERE environment_id=? AND status='done' AND outcome='inconclusive'`, environmentID).Scan(&s.InconclusiveOutcomes)
	_ = db.QueryRow(`SELECT COUNT(*) FROM environment_work_items WHERE environment_id=? AND status='done' AND outcome='failed'`, environmentID).Scan(&s.FailedOutcomes)
	items, err := db.ListEnvironmentWorkItems(environmentID, WorkItemFilter{ReadyOnly: true, Status: []string{WorkStatusOpen}, Limit: 200}, "", "")
	if err != nil {
		return s, err
	}
	s.ReadyWorkItems = len(items)
	return s, nil
}

// ClaimedWorkItemsForConversation returns work items currently claimed by a
// specific conversation across all environments. Used by the run lifecycle to
// release or annotate work when a conversation's run ends.
func (db *DB) ClaimedWorkItemsForConversation(conversationID string) ([]*EnvironmentWorkItem, error) {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return nil, nil
	}
	rows, err := db.Query(`SELECT `+workItemColumns+` FROM environment_work_items
		WHERE claimed_by_conversation = ? AND status = 'claimed'
		ORDER BY updated_at DESC`, conversationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EnvironmentWorkItem
	for rows.Next() {
		w, err := scanWorkItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// ReleaseConversationWorkItems releases work items claimed by a conversation
// and optionally scoped to a specific run. When runID is non-empty only items
// claimed by that run are released — this prevents one run from releasing
// another run's claims. It records the run's outcome and linked execution
// count for the next worker. Returns the number of items released.
func (db *DB) ReleaseConversationWorkItems(conversationID, runID, runStatus string, executionIDs []string) (int, error) {
	items, err := db.ClaimedWorkItemsForConversation(conversationID)
	if err != nil || len(items) == 0 {
		return 0, err
	}
	now := time.Now().UTC()
	released := 0
	runID = strings.TrimSpace(runID)
	for _, item := range items {
		if runID != "" && item.ClaimedByRun != "" && item.ClaimedByRun != runID {
			continue
		}
		linkedExecCount := db.countWorkExecutions(item.EnvironmentID, item.ID, item.ClaimGeneration)
		res, err := db.Exec(`UPDATE environment_work_items SET status='open', claimed_by='', claimed_by_conversation='',
			claimed_by_run='', lease_expires_at=NULL, updated_at=?, version=version+1
			WHERE environment_id=? AND id=? AND status='claimed' AND claimed_by_conversation=?`,
			now, item.EnvironmentID, item.ID, conversationID)
		if err != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n == 1 {
			released++
			detail := map[string]interface{}{
				"run_status":           runStatus,
				"run_id":               runID,
				"claim_generation":     item.ClaimGeneration,
				"linked_executions":    linkedExecCount,
			}
			_ = db.insertWorkEvent(db, item.EnvironmentID, item.ID, item.ObjectiveID,
				"work.auto_released", "system:run_lifecycle", conversationID, detail, now)
		}
	}
	return released, nil
}

// LinkExecutionToWorkItem records that a tool execution was produced while a
// work item was claimed. This is called by the execution infrastructure, not
// the model, so provenance is captured even if the model crashes.
func (db *DB) LinkExecutionToWorkItem(environmentID, workItemID, executionID string, claimGeneration int) error {
	environmentID = strings.TrimSpace(environmentID)
	workItemID = strings.TrimSpace(workItemID)
	executionID = strings.TrimSpace(executionID)
	if environmentID == "" || workItemID == "" || executionID == "" {
		return nil
	}
	_, err := db.Exec(`INSERT OR IGNORE INTO environment_work_executions
		(environment_id, work_item_id, execution_id, claim_generation, linked_at)
		VALUES (?,?,?,?,?)`,
		environmentID, workItemID, executionID, claimGeneration, time.Now().UTC())
	return err
}

// WorkItemExecutionIDs returns execution IDs linked to a specific claim
// generation of a work item. This is the scoped evidence query — it returns
// only executions produced during the specified claim, not all executions in
// the conversation.
func (db *DB) WorkItemExecutionIDs(environmentID, workItemID string, claimGeneration int) ([]string, error) {
	rows, err := db.Query(`SELECT execution_id FROM environment_work_executions
		WHERE environment_id=? AND work_item_id=? AND claim_generation=?
		ORDER BY linked_at ASC`,
		strings.TrimSpace(environmentID), strings.TrimSpace(workItemID), claimGeneration)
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

func (db *DB) countWorkExecutions(environmentID, workItemID string, claimGeneration int) int {
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM environment_work_executions
		WHERE environment_id=? AND work_item_id=? AND claim_generation=?`,
		environmentID, workItemID, claimGeneration).Scan(&n)
	return n
}

// WorkItemRecoverySummary builds context for a new agent picking up an
// auto-released work item. It includes the previous claim's executions and
// the last progress event so the successor can continue where the predecessor
// stopped.
type WorkItemRecoverySummary struct {
	WorkItemID          string   `json:"work_item_id"`
	PreviousStatus      string   `json:"previous_status"`
	RecoveryReason      string   `json:"recovery_reason"`
	PreviousRunID       string   `json:"previous_run_id,omitempty"`
	PreviousConversation string  `json:"previous_conversation,omitempty"`
	ClaimGeneration     int      `json:"claim_generation"`
	CompletedExecutions []string `json:"completed_executions,omitempty"`
	LastKnownProgress   string   `json:"last_known_progress,omitempty"`
	RemainingObjective  string   `json:"remaining_objective,omitempty"`
}

// BuildRecoverySummary constructs a recovery summary for a work item from its
// event history and linked executions. The summary is injected into the next
// agent's context so it can continue the work without repeating steps.
func (db *DB) BuildRecoverySummary(environmentID, workItemID string) (*WorkItemRecoverySummary, error) {
	item, err := db.GetEnvironmentWorkItem(environmentID, workItemID)
	if err != nil {
		return nil, err
	}
	summary := &WorkItemRecoverySummary{
		WorkItemID:         item.ID,
		PreviousStatus:     item.Status,
		ClaimGeneration:    item.ClaimGeneration,
		RemainingObjective: item.Title,
	}

	events, err := db.ListEnvironmentWorkEvents(environmentID, workItemID, 20)
	if err != nil {
		return nil, err
	}
	for _, e := range events {
		switch e.EventType {
		case "work.auto_released":
			if summary.RecoveryReason == "" {
				var detail map[string]interface{}
				_ = json.Unmarshal([]byte(e.DetailJSON), &detail)
				if rs, ok := detail["run_status"].(string); ok {
					summary.RecoveryReason = rs
				}
				if rid, ok := detail["run_id"].(string); ok {
					summary.PreviousRunID = rid
				}
				summary.PreviousConversation = e.ConversationID
			}
		case "work.execution_completed":
			if summary.LastKnownProgress == "" {
				var detail map[string]interface{}
				_ = json.Unmarshal([]byte(e.DetailJSON), &detail)
				if tool, ok := detail["tool_name"].(string); ok {
					summary.LastKnownProgress = "Last executed: " + tool
				}
			}
		}
	}

	if item.ClaimGeneration > 0 {
		execIDs, _ := db.WorkItemExecutionIDs(environmentID, workItemID, item.ClaimGeneration)
		summary.CompletedExecutions = execIDs
	}

	return summary, nil
}
