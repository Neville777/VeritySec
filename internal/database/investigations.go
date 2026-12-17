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

// Investigation status values. Only EvaluatedAnswered means the checklist was fully answered.
const (
	InvestigationStatusPending     = "pending"
	InvestigationStatusRunning     = "running"
	InvestigationStatusAnswered    = "answered"
	InvestigationStatusFailed      = "failed"
	InvestigationStatusNeedsReview = "needs_review"
	InvestigationStatusIncomplete  = "incomplete"
)

const (
	CheckStatusPending      = "pending"
	CheckStatusPass         = "pass"
	CheckStatusFail         = "fail"
	CheckStatusInconclusive = "inconclusive"
	CheckStatusNotTested    = "not_tested"
)

var ErrInvestigationNotFound = errors.New("investigation not found")

type Investigation struct {
	ID             string    `json:"id"`
	EnvironmentID  string    `json:"environment_id,omitempty"`
	ProjectID      string    `json:"project_id,omitempty"`
	EngagementID   string    `json:"engagement_id,omitempty"`
	ConversationID string    `json:"conversation_id"`
	CaseID         string    `json:"case_id"`
	Title          string    `json:"title"`
	Objective      string    `json:"objective"`
	BudgetTokens   int       `json:"budget_tokens"`
	Deadline       string    `json:"deadline,omitempty"`
	Status         string    `json:"status"`
	Evaluation     string    `json:"evaluation,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type InvestigationCheck struct {
	ID              string    `json:"id"`
	InvestigationID string    `json:"investigation_id"`
	CheckID         string    `json:"check_id"`
	Question        string    `json:"question"`
	Required        bool      `json:"required"`
	Status          string    `json:"status"`
	Evidence        string    `json:"evidence,omitempty"`
	Notes           string    `json:"notes,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (db *DB) initInvestigations() error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS investigations (
		id TEXT PRIMARY KEY, environment_id TEXT, project_id TEXT, engagement_id TEXT, conversation_id TEXT NOT NULL,
		case_id TEXT NOT NULL, title TEXT NOT NULL, objective TEXT NOT NULL DEFAULT '',
		budget_tokens INTEGER NOT NULL DEFAULT 0, deadline TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL, evaluation TEXT NOT NULL DEFAULT '', created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)`)
	if err != nil {
		return err
	}
	if err := db.ensureColumn("investigations", "environment_id", "TEXT"); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_investigations_environment ON investigations(environment_id)`); err != nil {
		return err
	}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS investigation_checks (
		id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, check_id TEXT NOT NULL, question TEXT NOT NULL,
		required INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'pending', evidence TEXT NOT NULL DEFAULT '',
		notes TEXT NOT NULL DEFAULT '', updated_at DATETIME NOT NULL, UNIQUE(investigation_id, check_id))`)
	if err != nil {
		return err
	}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS investigation_control (
		investigation_id TEXT PRIMARY KEY, completion_requested INTEGER NOT NULL DEFAULT 0, requested_at DATETIME)`)
	if err != nil {
		return err
	}
	// investigation_conversations records every conversation that has resumed an
	// investigation. The originating conversation_id on investigations stays the
	// provenance of the case; it is not the only interface that may work on it.
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS investigation_conversations (
		id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, conversation_id TEXT NOT NULL,
		attached_by TEXT NOT NULL DEFAULT '', attached_at DATETIME NOT NULL,
		UNIQUE(investigation_id, conversation_id))`)
	if err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_investigation_conversations_conversation ON investigation_conversations(conversation_id)`); err != nil {
		return err
	}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS investigation_usage (
		investigation_id TEXT PRIMARY KEY, prompt_tokens INTEGER NOT NULL DEFAULT 0, completion_tokens INTEGER NOT NULL DEFAULT 0,
		cached_tokens INTEGER NOT NULL DEFAULT 0, total_tokens INTEGER NOT NULL DEFAULT 0, cost_usd REAL NOT NULL DEFAULT 0,
		updated_at DATETIME NOT NULL)`)
	if err != nil {
		return err
	}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS investigation_events (
		id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, event_type TEXT NOT NULL, source TEXT NOT NULL DEFAULT '',
		execution_id TEXT NOT NULL DEFAULT '', evidence_id TEXT NOT NULL DEFAULT '', hypothesis_id TEXT NOT NULL DEFAULT '',
		correlation_id TEXT NOT NULL DEFAULT '', causation_id TEXT NOT NULL DEFAULT '', payload_json TEXT NOT NULL DEFAULT '{}',
		created_at DATETIME NOT NULL)`)
	if err != nil {
		return err
	}
	// Unique index on (investigation_id, correlation_id) for non-empty correlation_id values.
	// This allows idempotent event insertion: a second instance trying to record the same
	// event (same correlation_id) will get INSERT OR IGNORE, preventing duplicate audit records.
	_, err = db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_investigation_events_correlation ON investigation_events(investigation_id, correlation_id) WHERE correlation_id != ''`)
	if err != nil {
		return err
	}
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS investigation_objectives (
		id TEXT PRIMARY KEY, investigation_id TEXT NOT NULL, parent_id TEXT NOT NULL DEFAULT '', title TEXT NOT NULL,
		question TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'planner', status TEXT NOT NULL DEFAULT 'proposed',
		priority INTEGER NOT NULL DEFAULT 0, created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)`)
	return err
}

type CheckSpec struct {
	CheckID  string
	Question string
	Required bool
}

func (db *DB) CreateInvestigation(inv *Investigation, checks []CheckSpec) (*Investigation, error) {
	inv.CaseID = strings.TrimSpace(inv.CaseID)
	inv.Title = strings.TrimSpace(inv.Title)
	inv.ConversationID = strings.TrimSpace(inv.ConversationID)
	if inv.CaseID == "" || inv.Title == "" || inv.ConversationID == "" {
		return nil, errors.New("case_id, title and conversation_id are required")
	}
	if len(checks) == 0 {
		return nil, errors.New("at least one checklist item is required")
	}
	inv.ID = uuid.NewString()
	inv.EnvironmentID = db.environmentIDForConversation(inv.ConversationID)
	if inv.EnvironmentID == "" && inv.ProjectID != "" {
		inv.EnvironmentID = db.environmentIDForProject(inv.ProjectID)
	}
	now := time.Now().UTC()
	inv.Status, inv.CreatedAt, inv.UpdatedAt = InvestigationStatusRunning, now, now
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO investigations (id, environment_id, project_id, engagement_id, conversation_id, case_id, title, objective, budget_tokens, deadline, status, evaluation, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, inv.ID, nullIfEmpty(inv.EnvironmentID), nullIfEmpty(inv.ProjectID), nullIfEmpty(inv.EngagementID), inv.ConversationID,
		inv.CaseID, inv.Title, inv.Objective, inv.BudgetTokens, inv.Deadline, inv.Status, "", inv.CreatedAt, inv.UpdatedAt); err != nil {
		return nil, err
	}
	for _, c := range checks {
		c.CheckID = strings.TrimSpace(c.CheckID)
		c.Question = strings.TrimSpace(c.Question)
		if c.CheckID == "" || c.Question == "" {
			return nil, errors.New("every checklist item needs check_id and question")
		}
		if _, err := tx.Exec(`INSERT INTO investigation_checks (id, investigation_id, check_id, question, required, status, updated_at)
			VALUES (?,?,?,?,?,?,?)`, uuid.NewString(), inv.ID, c.CheckID, c.Question, boolToInt(c.Required), CheckStatusPending, now); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	_ = db.AppendInvestigationEvent(&InvestigationEvent{InvestigationID: inv.ID, Type: "InvestigationCreated", Source: "platform",
		PayloadJSON: fmt.Sprintf(`{"case_id":%q,"title":%q,"budget_tokens":%d}`, inv.CaseID, inv.Title, inv.BudgetTokens)})
	return inv, nil
}

func (db *DB) GetInvestigation(id string) (*Investigation, error) {
	var inv Investigation
	var created, updated string
	err := db.QueryRow(`SELECT id, COALESCE(environment_id,''), COALESCE(project_id,''), COALESCE(engagement_id,''), conversation_id, case_id, title, objective,
		budget_tokens, deadline, status, evaluation, created_at, updated_at FROM investigations WHERE id = ?`, id).
		Scan(&inv.ID, &inv.EnvironmentID, &inv.ProjectID, &inv.EngagementID, &inv.ConversationID, &inv.CaseID, &inv.Title, &inv.Objective,
			&inv.BudgetTokens, &inv.Deadline, &inv.Status, &inv.Evaluation, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvestigationNotFound
	}
	if err != nil {
		return nil, err
	}
	inv.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	inv.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return &inv, nil
}

// ListEnvironmentInvestigations returns the investigations that accumulated in an
// environment, including those started from conversations that have already closed.
// This is the discovery path a new agent/chat uses to resume work.
func (db *DB) ListEnvironmentInvestigations(environmentID string) ([]*Investigation, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	if _, err := db.GetEnvironment(environmentID); err != nil {
		return nil, err
	}
	if err := db.backfillEnvironmentOwnership(environmentID); err != nil {
		return nil, err
	}
	rows, err := db.Query(`SELECT id, COALESCE(environment_id,''), COALESCE(project_id,''), COALESCE(engagement_id,''), conversation_id, case_id, title, objective,
			budget_tokens, deadline, status, evaluation, created_at, updated_at
		FROM investigations WHERE environment_id = ? ORDER BY created_at DESC, id`, environmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Investigation{}
	for rows.Next() {
		var inv Investigation
		var created, updated string
		if err := rows.Scan(&inv.ID, &inv.EnvironmentID, &inv.ProjectID, &inv.EngagementID, &inv.ConversationID, &inv.CaseID, &inv.Title, &inv.Objective,
			&inv.BudgetTokens, &inv.Deadline, &inv.Status, &inv.Evaluation, &created, &updated); err != nil {
			return nil, err
		}
		inv.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		inv.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, &inv)
	}
	return out, rows.Err()
}

func (db *DB) ListInvestigationChecks(id string) ([]*InvestigationCheck, error) {
	rows, err := db.Query(`SELECT id, investigation_id, check_id, question, required, status, evidence, notes, updated_at
		FROM investigation_checks WHERE investigation_id = ? ORDER BY rowid`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*InvestigationCheck{}
	for rows.Next() {
		var c InvestigationCheck
		var required int
		err := rows.Scan(&c.ID, &c.InvestigationID, &c.CheckID, &c.Question, &required, &c.Status, &c.Evidence, &c.Notes, &c.UpdatedAt)
		if err != nil {
			return nil, err
		}
		c.Required = required != 0
		out = append(out, &c)
	}
	return out, rows.Err()
}

func (db *DB) ActiveInvestigationForConversation(conversationID string) (*Investigation, error) {
	var id string
	conversationID = strings.TrimSpace(conversationID)
	err := db.QueryRow(`SELECT id FROM investigations
		WHERE status IN (?, ?)
		  AND (conversation_id = ?
		       OR EXISTS (SELECT 1 FROM investigation_conversations ic
		                  WHERE ic.investigation_id = investigations.id AND ic.conversation_id = ?))
		ORDER BY created_at DESC LIMIT 1`,
		InvestigationStatusPending, InvestigationStatusRunning, conversationID, conversationID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return db.GetInvestigation(id)
}

// ResumeInvestigationForConversation makes an existing investigation of the
// environment active work for another conversation. The conversation is
// attached to the environment, and the resume is recorded as a provenance event.
// Resuming does not move evidence, checks or execution history between owners.
func (db *DB) ResumeInvestigationForConversation(environmentID, investigationID, conversationID, resumedBy string) (*Investigation, error) {
	environmentID = strings.TrimSpace(environmentID)
	investigationID = strings.TrimSpace(investigationID)
	conversationID = strings.TrimSpace(conversationID)
	if environmentID == "" || investigationID == "" || conversationID == "" {
		return nil, errors.New("environment_id, investigation_id and conversation_id are required")
	}
	inv, err := db.GetInvestigation(investigationID)
	if err != nil {
		return nil, err
	}
	if inv.EnvironmentID != environmentID {
		return nil, errors.New("investigation does not belong to this environment")
	}
	if inv.Status != InvestigationStatusPending && inv.Status != InvestigationStatusRunning {
		return nil, errors.New("only pending or running investigations can be resumed")
	}
	conv, err := db.GetConversation(conversationID)
	if err != nil {
		return nil, err
	}
	if env, err := db.activeEnvironmentForConversation(conv.ID); err != nil || env == nil || env.ID != environmentID {
		if _, attachErr := db.AttachConversationToEnvironment(conv.ID, environmentID, resumedBy); attachErr != nil {
			return nil, attachErr
		}
	}
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT OR IGNORE INTO investigation_conversations (id, investigation_id, conversation_id, attached_by, attached_at)
		VALUES (?,?,?,?,?)`, uuid.NewString(), investigationID, conversationID, strings.TrimSpace(resumedBy), now); err != nil {
		return nil, err
	}
	_ = db.AppendInvestigationEvent(&InvestigationEvent{
		InvestigationID: investigationID,
		Type:            "InvestigationResumed",
		Source:          "platform",
		CorrelationID:   "resume-" + conversationID,
		PayloadJSON:     `{"conversation_id":` + string(mustJSON(conversationID)) + `,"resumed_by":` + string(mustJSON(resumedBy)) + `}`,
	})
	return db.GetInvestigation(investigationID)
}

func mustJSON(value string) []byte {
	b, _ := json.Marshal(value)
	return b
}

func (db *DB) SetInvestigationCheck(investigationID, checkID, status, evidence, notes string) (*InvestigationCheck, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case CheckStatusPass, CheckStatusFail, CheckStatusInconclusive, CheckStatusNotTested:
	default:
		return nil, fmt.Errorf("status must be pass, fail, inconclusive or not_tested")
	}
	cur, err := db.GetInvestigation(investigationID)
	if err != nil {
		return nil, err
	}
	if cur.Status != InvestigationStatusPending && cur.Status != InvestigationStatusRunning {
		return nil, fmt.Errorf("investigation is already %s; its checklist is closed", cur.Status)
	}
	res, err := db.Exec(`UPDATE investigation_checks SET status=?, evidence=?, notes=?, updated_at=? WHERE investigation_id=? AND check_id=?`,
		status, strings.TrimSpace(evidence), strings.TrimSpace(notes), time.Now().UTC(), investigationID, strings.TrimSpace(checkID))
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, errors.New("check not found")
	}
	var c InvestigationCheck
	var required int
	if err := db.QueryRow(`SELECT id, investigation_id, check_id, question, required, status, evidence, notes, updated_at
		FROM investigation_checks WHERE investigation_id=? AND check_id=?`, investigationID, checkID).
		Scan(&c.ID, &c.InvestigationID, &c.CheckID, &c.Question, &required, &c.Status, &c.Evidence, &c.Notes, &c.UpdatedAt); err != nil {
		return nil, err
	}
	c.Required = required != 0
	_ = db.AppendInvestigationEvent(&InvestigationEvent{InvestigationID: investigationID, Type: "CheckResultRecorded", Source: "agent",
		PayloadJSON: fmt.Sprintf(`{"check_id":%q,"status":%q,"has_evidence":%t}`, c.CheckID, c.Status, strings.TrimSpace(c.Evidence) != "")})
	if ready, rerr := db.InvestigationReadyToComplete(investigationID); rerr == nil && ready {
		_ = db.RequestInvestigationCompletion(investigationID)
		// Persist the terminal state with the last required check, independent of any agent run
		// loop (direct MCP/tool calls never pass through the run finalizer). Idempotent.
		if _, ferr := db.FinalizeInvestigation(investigationID, "checklist_complete"); ferr != nil {
			return &c, ferr
		}
	}
	return &c, nil
}

// FinalizeInvestigation evaluates a checklist independently of the agent. A run that stopped with
// pending, not-tested or evidence-free checks is incomplete/needs_review, never answered.
func (db *DB) FinalizeInvestigation(investigationID, runStatus string) (*Investigation, error) {
	inv, err := db.GetInvestigation(investigationID)
	if err != nil {
		return nil, err
	}
	if inv.Status != InvestigationStatusPending && inv.Status != InvestigationStatusRunning {
		return inv, nil
	}
	checks, err := db.ListInvestigationChecks(investigationID)
	if err != nil {
		return nil, err
	}
	required := 0
	pending := 0
	notTested := 0
	failed := 0
	needsReview := 0
	for _, c := range checks {
		if !c.Required {
			continue
		}
		required++
		switch c.Status {
		case CheckStatusPending:
			pending++
		case CheckStatusFail:
			failed++
		case CheckStatusNotTested:
			notTested++
		case CheckStatusInconclusive:
			needsReview++
		case CheckStatusPass:
			if strings.TrimSpace(c.Evidence) == "" {
				needsReview++
			}
		default:
			needsReview++
		}
	}
	status, evaluation := InvestigationStatusAnswered, ""
	switch {
	case required == 0 || pending > 0 || notTested > 0:
		status = InvestigationStatusIncomplete
		evaluation = fmt.Sprintf("checklist incomplete: %d pending and %d not tested of %d required checks", pending, notTested, required)
	case needsReview > 0:
		status = InvestigationStatusNeedsReview
		evaluation = fmt.Sprintf("%d required check(s) were inconclusive, not tested, or passed without evidence", needsReview)
	case failed > 0:
		status = InvestigationStatusFailed
		evaluation = fmt.Sprintf("%d required check(s) failed", failed)
	}
	if status == InvestigationStatusAnswered && (runStatus == "token_budget_exhausted" || runStatus == "token_budget_paused" || runStatus == "iteration_limit_reached") {
		status = InvestigationStatusNeedsReview
		evaluation = "checklist is terminal but the run stopped on a token budget; independent review is required"
	}
	// Conditional on still being open so concurrent finalizers conclude exactly once.
	res, err := db.Exec(`UPDATE investigations SET status=?, evaluation=?, updated_at=? WHERE id=? AND status IN (?,?)`,
		status, evaluation, time.Now().UTC(), investigationID, InvestigationStatusPending, InvestigationStatusRunning)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		_ = db.AppendInvestigationEvent(&InvestigationEvent{InvestigationID: investigationID, Type: "InvestigationConcluded", Source: "platform",
			PayloadJSON: fmt.Sprintf(`{"status":%q,"evaluation":%q,"run_status":%q}`, status, evaluation, runStatus)})
	}
	return db.GetInvestigation(investigationID)
}

// InvestigationReadyToComplete reports whether every required check has a terminal result.
func (db *DB) InvestigationReadyToComplete(id string) (bool, error) {
	var required, pending int
	if err := db.QueryRow(`SELECT COUNT(*), SUM(CASE WHEN status = ? THEN 1 ELSE 0 END) FROM investigation_checks WHERE investigation_id = ? AND required = 1`,
		CheckStatusPending, id).Scan(&required, &pending); err != nil {
		return false, err
	}
	return required > 0 && pending == 0, nil
}

func (db *DB) RequestInvestigationCompletion(id string) error {
	_, err := db.Exec(`INSERT INTO investigation_control (investigation_id, completion_requested, requested_at) VALUES (?,1,?)
		ON CONFLICT(investigation_id) DO UPDATE SET completion_requested=1, requested_at=excluded.requested_at`, id, time.Now().UTC())
	if err == nil {
		_ = db.AppendInvestigationEvent(&InvestigationEvent{InvestigationID: id, Type: "InvestigationReadyToComplete", Source: "platform"})
	}
	return err
}

func (db *DB) InvestigationCompletionRequested(id string) (bool, error) {
	var requested int
	err := db.QueryRow(`SELECT completion_requested FROM investigation_control WHERE investigation_id = ?`, id).Scan(&requested)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return requested != 0, err
}

// RecordInvestigationUsage adds one model call's billable usage to the conversation's latest
// investigation. Usage follows the investigation across run continuations.
func (db *DB) RecordInvestigationUsage(conversationID string, prompt, completion, cached, total int, cost float64) error {
	var id string
	err := db.QueryRow(`SELECT id FROM investigations WHERE conversation_id = ? ORDER BY created_at DESC LIMIT 1`, strings.TrimSpace(conversationID)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = db.Exec(`INSERT INTO investigation_usage (investigation_id, prompt_tokens, completion_tokens, cached_tokens, total_tokens, cost_usd, updated_at)
		VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(investigation_id) DO UPDATE SET prompt_tokens=prompt_tokens+excluded.prompt_tokens,
		completion_tokens=completion_tokens+excluded.completion_tokens, cached_tokens=cached_tokens+excluded.cached_tokens,
		total_tokens=total_tokens+excluded.total_tokens, cost_usd=cost_usd+excluded.cost_usd, updated_at=excluded.updated_at`,
		id, prompt, completion, cached, total, cost, time.Now().UTC())
	return err
}

func (db *DB) InvestigationRemainingBudget(conversationID string) (budget, used int, ok bool) {
	var id string
	var budgetTokens int
	err := db.QueryRow(`SELECT id, budget_tokens FROM investigations WHERE conversation_id = ? AND status IN (?, ?) ORDER BY created_at DESC LIMIT 1`,
		strings.TrimSpace(conversationID), InvestigationStatusPending, InvestigationStatusRunning).Scan(&id, &budgetTokens)
	if err != nil || budgetTokens <= 0 {
		return 0, 0, false
	}
	_ = db.QueryRow(`SELECT total_tokens FROM investigation_usage WHERE investigation_id = ?`, id).Scan(&used)
	return budgetTokens, used, true
}

// InvestigationActionsSinceCheck counts substantive tool executions since the latest checklist
// update. Investigation bookkeeping tools are excluded so they never trip the gate themselves.
func (db *DB) InvestigationActionsSinceCheck(conversationID string) (int, *Investigation, error) {
	inv, err := db.ActiveInvestigationForConversation(conversationID)
	if err != nil || inv == nil {
		return 0, inv, err
	}
	since := inv.CreatedAt
	_ = db.QueryRow(`SELECT updated_at FROM investigation_checks WHERE investigation_id = ? ORDER BY updated_at DESC LIMIT 1`, inv.ID).Scan(&since)
	var count int
	err = db.QueryRow(`SELECT COUNT(*) FROM tool_executions WHERE conversation_id = ? AND created_at > ?
		AND tool_name NOT IN ('investigation_check','investigation_status')`, strings.TrimSpace(conversationID), since).Scan(&count)
	return count, inv, err
}

type InvestigationEvent struct {
	ID              string    `json:"id"`
	InvestigationID string    `json:"investigation_id"`
	Type            string    `json:"type"`
	Source          string    `json:"source,omitempty"`
	ExecutionID     string    `json:"execution_id,omitempty"`
	EvidenceID      string    `json:"evidence_id,omitempty"`
	HypothesisID    string    `json:"hypothesis_id,omitempty"`
	CorrelationID   string    `json:"correlation_id,omitempty"`
	CausationID     string    `json:"causation_id,omitempty"`
	PayloadJSON     string    `json:"payload_json,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

func (db *DB) AppendInvestigationEvent(ev *InvestigationEvent) error {
	if ev == nil || strings.TrimSpace(ev.InvestigationID) == "" || strings.TrimSpace(ev.Type) == "" {
		return errors.New("investigation_id and event type are required")
	}
	ev.ID = uuid.NewString()
	ev.CreatedAt = time.Now().UTC()
	if strings.TrimSpace(ev.PayloadJSON) == "" {
		ev.PayloadJSON = "{}"
	}
	// When a correlation_id is set, use INSERT OR IGNORE so a second application instance
	// recording the same event (same investigation + correlation_id) produces no duplicate.
	insert := `INSERT INTO investigation_events (id, investigation_id, event_type, source, execution_id, evidence_id, hypothesis_id,
		correlation_id, causation_id, payload_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`
	if strings.TrimSpace(ev.CorrelationID) != "" {
		insert = `INSERT OR IGNORE INTO investigation_events (id, investigation_id, event_type, source, execution_id, evidence_id, hypothesis_id,
		correlation_id, causation_id, payload_json, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)`
	}
	_, err := db.Exec(insert,
		ev.ID, ev.InvestigationID, ev.Type, ev.Source, ev.ExecutionID, ev.EvidenceID, ev.HypothesisID,
		ev.CorrelationID, ev.CausationID, ev.PayloadJSON, ev.CreatedAt)
	return err
}

func (db *DB) ListInvestigationEvents(id string) ([]*InvestigationEvent, error) {
	rows, err := db.Query(`SELECT id, investigation_id, event_type, source, execution_id, evidence_id, hypothesis_id,
		correlation_id, causation_id, payload_json, created_at FROM investigation_events WHERE investigation_id = ? ORDER BY created_at, rowid`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*InvestigationEvent{}
	for rows.Next() {
		var ev InvestigationEvent
		if err := rows.Scan(&ev.ID, &ev.InvestigationID, &ev.Type, &ev.Source, &ev.ExecutionID, &ev.EvidenceID, &ev.HypothesisID,
			&ev.CorrelationID, &ev.CausationID, &ev.PayloadJSON, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &ev)
	}
	return out, rows.Err()
}

type InvestigationObjective struct {
	ID              string    `json:"id"`
	InvestigationID string    `json:"investigation_id"`
	ParentID        string    `json:"parent_id,omitempty"`
	Title           string    `json:"title"`
	Question        string    `json:"question"`
	Source          string    `json:"source"`
	Status          string    `json:"status"`
	Priority        int       `json:"priority"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

func (db *DB) AddInvestigationObjective(o *InvestigationObjective) (*InvestigationObjective, error) {
	if o == nil || strings.TrimSpace(o.InvestigationID) == "" || strings.TrimSpace(o.Title) == "" || strings.TrimSpace(o.Question) == "" {
		return nil, errors.New("investigation_id, title and question are required")
	}
	o.ID = uuid.NewString()
	o.Source = strings.TrimSpace(o.Source)
	if o.Source == "" {
		o.Source = "planner"
	}
	o.Status = strings.TrimSpace(o.Status)
	if o.Status == "" {
		o.Status = "proposed"
	}
	o.CreatedAt, o.UpdatedAt = time.Now().UTC(), time.Now().UTC()
	_, err := db.Exec(`INSERT INTO investigation_objectives (id, investigation_id, parent_id, title, question, source, status, priority, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)`, o.ID, o.InvestigationID, o.ParentID, o.Title, o.Question, o.Source, o.Status, o.Priority, o.CreatedAt, o.UpdatedAt)
	return o, err
}

func (db *DB) ListInvestigationObjectives(id string) ([]*InvestigationObjective, error) {
	rows, err := db.Query(`SELECT id, investigation_id, parent_id, title, question, source, status, priority, created_at, updated_at
		FROM investigation_objectives WHERE investigation_id = ? ORDER BY priority DESC, created_at`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*InvestigationObjective{}
	for rows.Next() {
		var o InvestigationObjective
		if err := rows.Scan(&o.ID, &o.InvestigationID, &o.ParentID, &o.Title, &o.Question, &o.Source, &o.Status, &o.Priority, &o.CreatedAt, &o.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, &o)
	}
	return out, rows.Err()
}

// ApproveInvestigationObjective admits a proposed branch only when the platform policy allows it.
// Approved branches become required checks; the investigation reopens and any previous completion
// request is cleared.
func (db *DB) ApproveInvestigationObjective(investigationID, objectiveID string, maxBranches, minRemainingTokens int) (*InvestigationObjective, error) {
	var o InvestigationObjective
	err := db.QueryRow(`SELECT id, investigation_id, parent_id, title, question, source, status, priority, created_at, updated_at
		FROM investigation_objectives WHERE id=? AND investigation_id=?`, objectiveID, investigationID).
		Scan(&o.ID, &o.InvestigationID, &o.ParentID, &o.Title, &o.Question, &o.Source, &o.Status, &o.Priority, &o.CreatedAt, &o.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("objective not found")
	}
	if err != nil {
		return nil, err
	}
	if o.Status == "approved" {
		return &o, nil
	}
	if maxBranches <= 0 {
		maxBranches = 8
	}
	var approved int
	if err := db.QueryRow(`SELECT COUNT(*) FROM investigation_objectives WHERE investigation_id=? AND status='approved'`, investigationID).Scan(&approved); err != nil {
		return nil, err
	}
	if approved >= maxBranches {
		return nil, fmt.Errorf("objective branch limit reached (%d)", maxBranches)
	}
	budget, used, ok := db.investigationBudgetByID(investigationID)
	if ok && budget-used < minRemainingTokens {
		return nil, fmt.Errorf("insufficient investigation budget for a new branch (%d remaining)", budget-used)
	}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE investigation_objectives SET status='approved', updated_at=? WHERE id=?`, time.Now().UTC(), objectiveID); err != nil {
		return nil, err
	}
	checkID := "objective-" + o.ID[:8]
	if _, err := tx.Exec(`INSERT OR IGNORE INTO investigation_checks (id, investigation_id, check_id, question, required, status, updated_at)
		VALUES (?,?,?,?,1,?,?)`, uuid.NewString(), investigationID, checkID, o.Question, CheckStatusPending, time.Now().UTC()); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE investigations SET status=?, updated_at=? WHERE id=? AND status IN (?,?,?)`,
		InvestigationStatusRunning, time.Now().UTC(), investigationID, InvestigationStatusAnswered, InvestigationStatusNeedsReview, InvestigationStatusIncomplete); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT INTO investigation_control (investigation_id, completion_requested) VALUES (?,0)
		ON CONFLICT(investigation_id) DO UPDATE SET completion_requested=0`, investigationID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	o.Status = "approved"
	o.UpdatedAt = time.Now().UTC()
	_ = db.AppendInvestigationEvent(&InvestigationEvent{InvestigationID: investigationID, Type: "ObjectiveApproved", Source: "platform",
		PayloadJSON: fmt.Sprintf(`{"objective_id":%q,"check_id":%q}`, o.ID, checkID)})
	return &o, nil
}

func (db *DB) investigationBudgetByID(id string) (budget, used int, ok bool) {
	if err := db.QueryRow(`SELECT budget_tokens FROM investigations WHERE id=?`, id).Scan(&budget); err != nil || budget <= 0 {
		return 0, 0, false
	}
	_ = db.QueryRow(`SELECT total_tokens FROM investigation_usage WHERE investigation_id=?`, id).Scan(&used)
	return budget, used, true
}
