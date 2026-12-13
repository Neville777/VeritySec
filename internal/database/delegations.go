package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Delegation statuses.
const (
	DelegationPendingApproval = "pending_approval"
	DelegationApproved        = "approved"
	DelegationRunning         = "running"
	DelegationCompleted       = "completed"
	DelegationRefused         = "refused"
	DelegationFailed          = "failed"
	DelegationDenied          = "denied"
	DelegationExpired         = "expired"
	DelegationCancelled       = "cancelled"
)

// AuthorTypeDelegate marks an assistant message that is a delegate's contribution.
const AuthorTypeDelegate = "delegate"

// DelegationTerminal reports whether a status can no longer change.
func DelegationTerminal(status string) bool {
	switch status {
	case DelegationCompleted, DelegationRefused, DelegationFailed, DelegationDenied, DelegationExpired, DelegationCancelled:
		return true
	}
	return false
}

// Delegation is one request to another AI participant for a targeted contribution.
type Delegation struct {
	ID                       string          `json:"id"`
	ConversationID           string          `json:"conversationId"`
	EnvironmentID            string          `json:"environmentId"`
	RequestedByParticipantID string          `json:"requestedByParticipantId"`
	RequestedByMessageID     string          `json:"requestedByMessageId"`
	RequestedByUserID        string          `json:"-"`
	TargetChannelID          string          `json:"targetChannelId"`
	TargetChannelName        string          `json:"targetChannelName,omitempty"`
	TargetParticipantID      string          `json:"targetParticipantId"`
	TargetProvider           string          `json:"targetProvider"`
	TargetModel              string          `json:"targetModel"`
	TurnKey                  string          `json:"-"`
	Objective                string          `json:"objective"`
	EvidenceRefs             []string        `json:"evidenceRefs"`
	ExpectedOutput           []string        `json:"expectedOutput"`
	Status                   string          `json:"status"`
	DenialCode               string          `json:"denialCode"`
	Approval                 json.RawMessage `json:"approval,omitempty"`
	ApprovalID               string          `json:"approvalId,omitempty"`
	ResultMessageID          string          `json:"resultMessageId"`
	CostUSD                  *float64        `json:"costUsd"`
	Tokens                   int             `json:"tokens"`
	Budget                   json.RawMessage `json:"budget,omitempty"`
	RequestDigest            string          `json:"requestDigest"`
	ContextJSON              string          `json:"-"`
	CreatedAt                time.Time       `json:"createdAt"`
	StartedAt                *time.Time      `json:"startedAt"`
	FinishedAt               *time.Time      `json:"finishedAt"`
	// RunID identifies the run attempt (set when the row moves to running).
	RunID string `json:"runId,omitempty"`
	// CancelReason says why a delegation ended without completing: user, restart, timeout, approval_timeout.
	CancelReason string `json:"cancelReason,omitempty"`
	// LateResultJSON is the redacted, capped record of a result discarded because it arrived late (admin inspection
	// through GET /api/delegations/:id only).
	LateResultJSON string `json:"-"`
}

// Why a delegation ended without completing.
const (
	CancelReasonUser            = "user"
	CancelReasonRestart         = "restart"
	CancelReasonTimeout         = "timeout"
	CancelReasonApprovalTimeout = "approval_timeout"
)

const delegationColumns = `id, conversation_id, environment_id, requested_by_participant_id, requested_by_message_id, requested_by_user_id,
	target_channel_id, target_channel_name, target_participant_id, target_provider, target_model, turn_key, objective, evidence_refs_json, expected_output_json,
	status, denial_code, approval_json, approval_id, result_message_id, cost_usd, tokens, budget_json, request_digest, context_json, created_at, started_at, finished_at, run_id, cancel_reason, late_result_json`

func scanDelegation(row interface{ Scan(dest ...any) error }) (*Delegation, error) {
	var d Delegation
	var refs, expected, approval, budget, created string
	var cost sql.NullFloat64
	var started, finished sql.NullString
	if err := row.Scan(&d.ID, &d.ConversationID, &d.EnvironmentID, &d.RequestedByParticipantID, &d.RequestedByMessageID, &d.RequestedByUserID,
		&d.TargetChannelID, &d.TargetChannelName, &d.TargetParticipantID, &d.TargetProvider, &d.TargetModel, &d.TurnKey, &d.Objective, &refs, &expected,
		&d.Status, &d.DenialCode, &approval, &d.ApprovalID, &d.ResultMessageID, &cost, &d.Tokens, &budget, &d.RequestDigest, &d.ContextJSON, &created, &started, &finished, &d.RunID, &d.CancelReason, &d.LateResultJSON); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(refs), &d.EvidenceRefs)
	_ = json.Unmarshal([]byte(expected), &d.ExpectedOutput)
	if d.EvidenceRefs == nil {
		d.EvidenceRefs = []string{}
	}
	if d.ExpectedOutput == nil {
		d.ExpectedOutput = []string{}
	}
	if strings.TrimSpace(approval) != "" && json.Valid([]byte(approval)) {
		d.Approval = json.RawMessage(approval)
	}
	if strings.TrimSpace(budget) != "" && json.Valid([]byte(budget)) {
		d.Budget = json.RawMessage(budget)
	}
	if cost.Valid {
		v := cost.Float64
		d.CostUSD = &v
	}
	d.CreatedAt = parseDBTime(created)
	if started.Valid && started.String != "" {
		t := parseDBTime(started.String)
		d.StartedAt = &t
	}
	if finished.Valid && finished.String != "" {
		t := parseDBTime(finished.String)
		d.FinishedAt = &t
	}
	return &d, nil
}

// CreateDelegation inserts a new delegation row (ID and CreatedAt are filled in when empty).
func (db *DB) CreateDelegation(d *Delegation) error {
	if d == nil || strings.TrimSpace(d.ConversationID) == "" {
		return errors.New("conversation id is required")
	}
	if d.ID == "" {
		d.ID = "dlg_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now()
	}
	if d.Status == "" {
		d.Status = DelegationPendingApproval
	}
	refs, _ := json.Marshal(nonNilStrings(d.EvidenceRefs))
	expected, _ := json.Marshal(nonNilStrings(d.ExpectedOutput))
	_, err := db.Exec(`INSERT INTO delegations (id, conversation_id, environment_id, requested_by_participant_id, requested_by_message_id, requested_by_user_id,
		target_channel_id, target_channel_name, target_participant_id, target_provider, target_model, turn_key, objective, evidence_refs_json, expected_output_json,
		status, denial_code, approval_json, approval_id, result_message_id, budget_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.ConversationID, d.EnvironmentID, d.RequestedByParticipantID, d.RequestedByMessageID, d.RequestedByUserID,
		d.TargetChannelID, d.TargetChannelName, d.TargetParticipantID, d.TargetProvider, d.TargetModel, d.TurnKey, d.Objective, string(refs), string(expected),
		d.Status, d.DenialCode, string(d.Approval), d.ApprovalID, d.ResultMessageID, string(d.Budget), d.CreatedAt)
	return err
}

func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// GetDelegation loads one delegation.
func (db *DB) GetDelegation(id string) (*Delegation, error) {
	return scanDelegation(db.QueryRow(`SELECT `+delegationColumns+` FROM delegations WHERE id = ?`, strings.TrimSpace(id)))
}

// ListDelegations returns the delegations of a conversation, oldest first.
func (db *DB) ListDelegations(conversationID string) ([]Delegation, error) {
	rows, err := db.Query(`SELECT `+delegationColumns+` FROM delegations WHERE conversation_id = ? ORDER BY created_at ASC, rowid ASC`, conversationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Delegation{}
	for rows.Next() {
		d, err := scanDelegation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

// CountDelegations counts the delegations of a conversation that were not denied up front. A non-empty turnKey
// restricts the count to one user turn.
func (db *DB) CountDelegations(conversationID, turnKey string) int {
	q := `SELECT COUNT(*) FROM delegations WHERE conversation_id = ? AND status <> ?`
	args := []any{conversationID, DelegationDenied}
	if turnKey != "" {
		q += ` AND turn_key = ?`
		args = append(args, turnKey)
	}
	var n int
	_ = db.QueryRow(q, args...).Scan(&n)
	return n
}

// delegationPreRun are the states in which an approval can still be recorded or a delegation finished without a run.
const delegationPreRun = `('pending_approval','approved')`

// SetDelegationApproval records the approval request / decision and reports whether it was applied. It only applies
// while the delegation is still waiting (pending_approval or approved): a cancelled, expired or running row is never
// changed, so a late approval cannot resurrect it.
func (db *DB) SetDelegationApproval(id, status, approvalID string, approval any) bool {
	b, _ := json.Marshal(approval)
	res, err := db.Exec(`UPDATE delegations SET status = ?, approval_id = COALESCE(NULLIF(?, ''), approval_id), approval_json = ?
		WHERE id = ? AND status IN `+delegationPreRun, status, approvalID, string(b), id)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n > 0
}

// MarkDelegationRunning moves an approved delegation to running under a new execution identity. It reports whether
// the transition happened (false when the delegation was cancelled, expired or is not approved).
func (db *DB) MarkDelegationRunning(id, runID string) bool {
	if strings.TrimSpace(runID) == "" {
		return false
	}
	res, err := db.Exec(`UPDATE delegations SET status = 'running', run_id = ?, started_at = ? WHERE id = ? AND status = 'approved'`, runID, time.Now(), id)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n > 0
}

// DelegationFinish describes a terminal transition.
type DelegationFinish struct {
	Status          string
	DenialCode      string
	CancelReason    string
	ResultMessageID string
	CostUSD         *float64
	Tokens          int
}

func (db *DB) finishDelegation(id, runID string, f DelegationFinish, fromClause string, args ...any) bool {
	if !DelegationTerminal(f.Status) {
		return false
	}
	var cost any
	if f.CostUSD != nil {
		cost = *f.CostUSD
	}
	all := append([]any{f.Status, f.DenialCode, f.CancelReason, f.ResultMessageID, cost, f.Tokens, time.Now(), id}, args...)
	res, err := db.Exec(`UPDATE delegations SET status = ?, denial_code = ?, cancel_reason = ?, result_message_id = COALESCE(NULLIF(?, ''), result_message_id),
		cost_usd = ?, tokens = ?, finished_at = ? WHERE id = ? AND `+fromClause, all...)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n > 0
}

// FinishDelegation moves a delegation that never started running (pending_approval or approved) to a terminal
// status. It reports whether this call made the transition; any other state (running included) is left alone.
func (db *DB) FinishDelegation(id string, f DelegationFinish) bool {
	return db.finishDelegation(id, "", f, `status IN `+delegationPreRun)
}

// FinishDelegationRun moves a RUNNING delegation to a terminal status, only when its execution identity is runID.
// A false result means the transition did not happen (cancelled, expired or another run owns the row): the caller
// holds a late result.
func (db *DB) FinishDelegationRun(id, runID string, f DelegationFinish) bool {
	if strings.TrimSpace(runID) == "" {
		return false
	}
	return db.finishDelegation(id, runID, f, `status = 'running' AND run_id = ?`, runID)
}

// CancelDelegation cancels a pending, approved or running delegation with a reason. It reports whether this call made
// the transition (a terminal row yields false, so a double cancel or a cancel after completion changes nothing).
func (db *DB) CancelDelegation(id, reason string) bool {
	return db.finishDelegation(id, "", DelegationFinish{Status: DelegationCancelled, CancelReason: reason}, `status IN ('pending_approval','approved','running')`)
}

// RecordLateDelegationResult stores the cost of a result that arrived after the delegation stopped running and an
// optional redacted, capped record of it. It never changes the status, the result message or the finish time. Tokens
// and cost are only written when the row's run identity is runID.
func (db *DB) RecordLateDelegationResult(id, runID string, tokens int, costUSD *float64, lateJSON string) error {
	var cost any
	if costUSD != nil {
		cost = *costUSD
	}
	if _, err := db.Exec(`UPDATE delegations SET tokens = ?, cost_usd = ? WHERE id = ? AND run_id = ? AND run_id <> ''`, tokens, cost, id, runID); err != nil {
		return err
	}
	_, err := db.Exec(`UPDATE delegations SET late_result_json = ? WHERE id = ?`, lateJSON, id)
	return err
}

// DelegationUsage sums the recorded model calls attributed to a message (the delegate's contribution message).
func (db *DB) DelegationUsage(messageID string) (tokens int, costUSD *float64, calls int) {
	if strings.TrimSpace(messageID) == "" || db.ensureModelCallUsage() != nil {
		return 0, nil, 0
	}
	var cost sql.NullFloat64
	if err := db.QueryRow(`SELECT COALESCE(SUM(total_tokens),0), SUM(cost_usd), COUNT(*) FROM model_call_usage WHERE message_id = ?`, messageID).Scan(&tokens, &cost, &calls); err != nil {
		return 0, nil, 0
	}
	if cost.Valid {
		v := cost.Float64
		costUSD = &v
	}
	return tokens, costUSD, calls
}

// AddDelegateMessage stores a delegate's contribution as an assistant message of the conversation, authored by the
// delegate participant (channel + model). The message is labelled authorType "delegate", unverified, and is excluded
// from every model-facing replay: the delegator sees it only through the delegate_task tool result.
// completion is a Completion* status; refusal is set for a provider refusal (the refusal text is never stored as
// content).
func (db *DB) AddDelegateMessage(conversationID, delegationID, content string, in ParticipantInput, completion string, refusal *MessageRefusal) (*Message, *Participant, error) {
	msg, err := db.AddMessage(conversationID, "assistant", content, nil)
	if err != nil {
		return nil, nil, err
	}
	p, err := db.AssignAssistantAuthor(msg.ID, conversationID, in)
	if err != nil {
		return nil, nil, err
	}
	if _, err := db.Exec(`UPDATE messages SET author_type = ?, delegation_id = ?, unverified = 1 WHERE id = ?`, AuthorTypeDelegate, delegationID, msg.ID); err != nil {
		return nil, nil, err
	}
	if err := db.SetMessageOutcome(msg.ID, completion, refusal, true); err != nil {
		return nil, nil, err
	}
	return msg, p, nil
}

// attachDelegationMeta fills authorType/delegationId/unverified of delegate messages.
func (db *DB) attachDelegationMeta(conversationID string, msgs []Message) {
	if len(msgs) == 0 {
		return
	}
	rows, err := db.Query(`SELECT id, COALESCE(author_type,''), COALESCE(delegation_id,''), unverified FROM messages
		WHERE conversation_id = ? AND (author_type IS NOT NULL AND author_type <> '')`, conversationID)
	if err != nil {
		return
	}
	defer rows.Close()
	type meta struct {
		typ, delegation string
		unverified      bool
	}
	metas := map[string]meta{}
	for rows.Next() {
		var id string
		var m meta
		var u int
		if rows.Scan(&id, &m.typ, &m.delegation, &u) != nil {
			return
		}
		m.unverified = u != 0
		metas[id] = m
	}
	if len(metas) == 0 {
		return
	}
	for i := range msgs {
		if m, ok := metas[msgs[i].ID]; ok {
			msgs[i].AuthorType, msgs[i].DelegationID, msgs[i].Unverified = m.typ, m.delegation, m.unverified
		}
	}
}

var evidenceTokenRE = regexp.MustCompile(`[0-9A-Za-z][0-9A-Za-z_-]{7,}`)

// EvidenceCitesOnlyDelegation reports whether free-text evidence for an investigation check cites a delegation (its
// id or its contribution message) but no real, recorded evidence: a delegate's say-so can never make a check pass.
// Real evidence is a stored tool execution (other than delegate_task itself) or a stored evidence item.
func (db *DB) EvidenceCitesOnlyDelegation(conversationID, evidence string) bool {
	evidence = strings.TrimSpace(evidence)
	if evidence == "" {
		return false
	}
	ids := map[string]bool{}
	rows, err := db.Query(`SELECT id, result_message_id FROM delegations WHERE conversation_id = ?`, conversationID)
	if err != nil {
		return false
	}
	for rows.Next() {
		var id, msg string
		if rows.Scan(&id, &msg) == nil {
			ids[id] = true
			if msg != "" {
				ids[msg] = true
			}
		}
	}
	rows.Close()
	cites := false
	for _, tok := range evidenceTokenRE.FindAllString(evidence, -1) {
		if ids[tok] {
			cites = true
			continue
		}
		var n int
		if db.QueryRow(`SELECT COUNT(*) FROM tool_executions WHERE id = ? AND tool_name <> 'delegate_task'`, tok).Scan(&n) == nil && n > 0 {
			return false
		}
		if db.QueryRow(`SELECT COUNT(*) FROM evidence WHERE id = ?`, tok).Scan(&n) == nil && n > 0 {
			return false
		}
	}
	return cites
}

// ParticipantInConversation reports whether the participant belongs to the conversation.
func (db *DB) ParticipantInConversation(participantID, conversationID string) bool {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM conversation_participants WHERE id = ? AND conversation_id = ?`,
		strings.TrimSpace(participantID), strings.TrimSpace(conversationID)).Scan(&n); err != nil {
		return false
	}
	return n > 0
}

// FinishDelegateMessage sets the final content and outcome of a delegate's contribution message. A failed or
// cancelled delegate never leaves model text behind (content is cleared); a refusal keeps its typed reason.
func (db *DB) FinishDelegateMessage(messageID, content, completion string, refusal *MessageRefusal) error {
	if _, err := db.Exec(`UPDATE messages SET content = ?, updated_at = ? WHERE id = ?`, content, time.Now(), messageID); err != nil {
		return err
	}
	return db.SetMessageOutcome(messageID, completion, refusal, true)
}

// RecoverOrphanedDelegations cancels delegations that were still pending, approved or running when the process
// stopped (their runs died with it), records cancel_reason "restart", finishes their empty contribution messages as
// cancelled and returns how many were changed. A completion that somehow arrives afterwards finds the row no longer
// running and is discarded by FinishDelegationRun.
func (db *DB) RecoverOrphanedDelegations() int {
	var msgs []string
	if rows, err := db.Query(`SELECT result_message_id FROM delegations WHERE status IN ('pending_approval','approved','running') AND result_message_id <> ''`); err == nil {
		for rows.Next() {
			var m string
			if rows.Scan(&m) == nil {
				msgs = append(msgs, m)
			}
		}
		rows.Close()
	}
	res, err := db.Exec(`UPDATE delegations SET status = 'cancelled', cancel_reason = ?, finished_at = ? WHERE status IN ('pending_approval','approved','running')`, CancelReasonRestart, time.Now())
	if err != nil {
		return 0
	}
	for _, m := range msgs {
		_ = db.FinishDelegateMessage(m, "", CompletionCancelled, nil)
	}
	n, _ := res.RowsAffected()
	return int(n)
}

// SetDelegationTarget records the resolved delegate (and, once it exists, its participant and result message).
func (db *DB) SetDelegationTarget(id, channelID, channelName, provider, model, participantID, resultMessageID string) error {
	_, err := db.Exec(`UPDATE delegations SET target_channel_id = ?, target_channel_name = ?, target_provider = ?, target_model = ?,
		target_participant_id = COALESCE(NULLIF(?, ''), target_participant_id), result_message_id = COALESCE(NULLIF(?, ''), result_message_id) WHERE id = ?`,
		channelID, channelName, provider, model, participantID, resultMessageID, id)
	return err
}

// SetDelegationBudget stores the budget the delegation runs under.
func (db *DB) SetDelegationBudget(id string, budget any) error {
	b, _ := json.Marshal(budget)
	_, err := db.Exec(`UPDATE delegations SET budget_json = ? WHERE id = ?`, string(b), id)
	return err
}

// SetDelegationContext stores the request digest an approval is bound to and the exact context package sent to the
// delegate (already redacted and size-capped by the caller).
func (db *DB) SetDelegationContext(id, digest, contextJSON string) error {
	_, err := db.Exec(`UPDATE delegations SET request_digest = COALESCE(NULLIF(?, ''), request_digest),
		context_json = COALESCE(NULLIF(?, ''), context_json) WHERE id = ?`, digest, contextJSON, id)
	return err
}
