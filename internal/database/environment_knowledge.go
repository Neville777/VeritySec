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

const (
	ObservationAccessMembers  = "members"
	ObservationAccessManagers = "managers"
	ObservationAccessDisabled = "disabled"

	KnowledgeLinkObserved   = EpistemicObserved
	KnowledgeLinkInferred   = EpistemicInferred
	KnowledgeLinkHypothesis = EpistemicHypothesis
)

var observationAccessModes = map[string]bool{
	ObservationAccessMembers: true, ObservationAccessManagers: true, ObservationAccessDisabled: true,
}

var observationTransitions = map[string]map[string]bool{
	EpistemicObserved:   {EpistemicHypothesis: true, EpistemicValidated: true, EpistemicRefuted: true},
	EpistemicInferred:   {EpistemicHypothesis: true, EpistemicValidated: true, EpistemicRefuted: true},
	EpistemicHypothesis: {EpistemicValidated: true, EpistemicRefuted: true, EpistemicStale: true},
	EpistemicValidated:  {EpistemicRefuted: true, EpistemicStale: true},
	EpistemicRefuted:    {EpistemicHypothesis: true},
	EpistemicStale:      {EpistemicHypothesis: true},
}

// ObservationPolicy controls which environment callers may opt into sensitive
// or inferred observations. The agent requests a flag; the policy decides.
type ObservationPolicy struct {
	EnvironmentID string    `json:"environment_id"`
	SensitiveMode string    `json:"sensitive_mode"`
	InferredMode  string    `json:"inferred_mode"`
	UpdatedBy     string    `json:"updated_by,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ObservationAccess is the resolved projection for one caller.
type ObservationAccess struct {
	Policy       ObservationPolicy
	CanSensitive bool
	CanInferred  bool
}

type ObservationReview struct {
	ID            string    `json:"id"`
	ObservationID string    `json:"observation_id"`
	EnvironmentID string    `json:"environment_id"`
	FromState     string    `json:"from_state"`
	ToState       string    `json:"to_state"`
	EvidenceRef   string    `json:"evidence_ref,omitempty"`
	Note          string    `json:"note,omitempty"`
	Actor         string    `json:"actor"`
	CreatedAt     time.Time `json:"created_at"`
}

type KnowledgeLink struct {
	ID            string    `json:"id"`
	EnvironmentID string    `json:"environment_id"`
	FromKind      string    `json:"from_kind"`
	FromID        string    `json:"from_id"`
	ToKind        string    `json:"to_kind"`
	ToID          string    `json:"to_id"`
	Relation      string    `json:"relation"`
	Epistemic     string    `json:"epistemic_state"`
	Confidence    float64   `json:"confidence"`
	Note          string    `json:"note,omitempty"`
	CreatedBy     string    `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
}

type CreateKnowledgeLinkInput struct {
	FromKind   string
	FromID     string
	ToKind     string
	ToID       string
	Relation   string
	Epistemic  string
	Confidence float64
	Note       string
}

func (db *DB) initEnvironmentKnowledge() error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_observation_policies (
		environment_id TEXT PRIMARY KEY,
		sensitive_mode TEXT NOT NULL DEFAULT 'members',
		inferred_mode TEXT NOT NULL DEFAULT 'members',
		updated_by TEXT NOT NULL DEFAULT '',
		updated_at DATETIME NOT NULL)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_observation_reviews (
		id TEXT PRIMARY KEY,
		observation_id TEXT NOT NULL,
		environment_id TEXT NOT NULL,
		from_state TEXT NOT NULL,
		to_state TEXT NOT NULL,
		evidence_ref TEXT NOT NULL DEFAULT '',
		note TEXT NOT NULL DEFAULT '',
		actor TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_observation_reviews_obs ON environment_observation_reviews(observation_id, created_at)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_knowledge_links (
		id TEXT PRIMARY KEY,
		environment_id TEXT NOT NULL,
		from_kind TEXT NOT NULL,
		from_id TEXT NOT NULL,
		to_kind TEXT NOT NULL,
		to_id TEXT NOT NULL,
		relation TEXT NOT NULL,
		epistemic_state TEXT NOT NULL DEFAULT 'OBSERVED',
		confidence REAL NOT NULL DEFAULT 0.5,
		note TEXT NOT NULL DEFAULT '',
		created_by TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL,
		UNIQUE(environment_id, from_kind, from_id, to_kind, to_id, relation))`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_knowledge_links_env ON environment_knowledge_links(environment_id, created_at)`); err != nil {
		return err
	}
	return nil
}

func normalizeAccessMode(mode string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if !observationAccessModes[mode] {
		return "", fmt.Errorf("unknown observation access mode %q", mode)
	}
	return mode, nil
}

// GetObservationPolicy returns the stored policy or member-level defaults.
func (db *DB) GetObservationPolicy(environmentID string) (*ObservationPolicy, error) {
	environmentID = strings.TrimSpace(environmentID)
	p := &ObservationPolicy{EnvironmentID: environmentID, SensitiveMode: ObservationAccessMembers, InferredMode: ObservationAccessMembers}
	var sensitive, inferred, updatedBy string
	var updated sql.NullTime
	err := db.QueryRow(`SELECT sensitive_mode, inferred_mode, COALESCE(updated_by,''), updated_at FROM environment_observation_policies WHERE environment_id=?`, environmentID).
		Scan(&sensitive, &inferred, &updatedBy, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	p.SensitiveMode, p.InferredMode, p.UpdatedBy = sensitive, inferred, updatedBy
	if updated.Valid {
		p.UpdatedAt = updated.Time
	}
	return p, nil
}

// SetObservationPolicy stores a policy and records an audit event. Values are
// member-level defaults unless tightened.
func (db *DB) SetObservationPolicy(environmentID, sensitive, inferred, actor string) (*ObservationPolicy, error) {
	environmentID = strings.TrimSpace(environmentID)
	actor = strings.TrimSpace(actor)
	var err error
	if sensitive, err = normalizeAccessMode(sensitive); err != nil {
		return nil, err
	}
	if inferred, err = normalizeAccessMode(inferred); err != nil {
		return nil, err
	}
	if _, err := db.GetEnvironment(environmentID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO environment_observation_policies
		(environment_id, sensitive_mode, inferred_mode, updated_by, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(environment_id) DO UPDATE SET sensitive_mode=excluded.sensitive_mode,
			inferred_mode=excluded.inferred_mode, updated_by=excluded.updated_by, updated_at=excluded.updated_at`,
		environmentID, sensitive, inferred, actor, now); err != nil {
		return nil, err
	}
	detail, _ := json.Marshal(map[string]string{"sensitive_mode": sensitive, "inferred_mode": inferred})
	if err := db.insertEnvironmentAudit(tx, environmentID, actor, "observation_policy.updated", "", string(detail), now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return db.GetObservationPolicy(environmentID)
}

// ObservationAccess resolves policy and membership. A caller cannot widen its
// own access by setting include_sensitive; only the policy can.
func (db *DB) ObservationAccess(environmentID, userID, scope string) (*ObservationAccess, error) {
	environmentID = strings.TrimSpace(environmentID)
	userID = strings.TrimSpace(userID)
	policy, err := db.GetObservationPolicy(environmentID)
	if err != nil {
		return nil, err
	}
	if scope == "" && userID != "" {
		if resolved, rerr := db.ResolveRBACAccess(userID); rerr == nil {
			scope = resolved.Scope
		}
	}
	access := &ObservationAccess{Policy: *policy}
	accessible := userID == "" || db.EnvironmentAccessibleBy(environmentID, userID, scope)
	manage := userID != "" && db.UserCanManageEnvironment(environmentID, userID, scope)
	access.CanSensitive = accessible && (policy.SensitiveMode == ObservationAccessMembers ||
		(policy.SensitiveMode == ObservationAccessManagers && manage))
	access.CanInferred = accessible && (policy.InferredMode == ObservationAccessMembers ||
		(policy.InferredMode == ObservationAccessManagers && manage))
	return access, nil
}

func observationEvidence(db *DB, environmentID, ref string) error {
	kind, id, ok := strings.Cut(strings.TrimSpace(ref), ":")
	if !ok || strings.TrimSpace(id) == "" {
		return errors.New("evidence_ref must be artifact:<id> or observation:<id>")
	}
	switch kind {
	case "artifact":
		_, err := db.GetEnvironmentArtifact(environmentID, id)
		return err
	case "observation":
		_, err := db.GetEnvironmentObservation(environmentID, id)
		return err
	default:
		return errors.New("evidence_ref must be artifact:<id> or observation:<id>")
	}
}

// ReviewEnvironmentObservation applies one explicit epistemic transition. It is
// the only path that promotes observed/inferred material to validated or refuted.
func (db *DB) ReviewEnvironmentObservation(environmentID, observationID, toState, evidenceRef, note, actor string) (*EnvironmentObservation, error) {
	environmentID = strings.TrimSpace(environmentID)
	observationID = strings.TrimSpace(observationID)
	toState = strings.ToUpper(strings.TrimSpace(toState))
	evidenceRef = strings.TrimSpace(evidenceRef)
	note = sanitizeObservationField("note", note, 1000)
	actor = strings.TrimSpace(actor)
	if !epistemicStates[toState] {
		return nil, fmt.Errorf("unknown epistemic state %q", toState)
	}
	obs, err := db.GetEnvironmentObservation(environmentID, observationID)
	if err != nil {
		return nil, err
	}
	if obs.Status != ObservationStatusActive {
		return nil, errors.New("only active observations can be reviewed")
	}
	if !observationTransitions[obs.EpistemicState][toState] {
		return nil, fmt.Errorf("cannot move observation from %s to %s", obs.EpistemicState, toState)
	}
	if toState == EpistemicValidated || toState == EpistemicRefuted {
		if evidenceRef == "" {
			return nil, fmt.Errorf("%s requires evidence_ref", strings.ToLower(toState))
		}
		if err := observationEvidence(db, environmentID, evidenceRef); err != nil {
			return nil, fmt.Errorf("evidence_ref: %w", err)
		}
		if strings.TrimSpace(evidenceRef) == "observation:"+observationID {
			return nil, errors.New("evidence_ref cannot be the observation itself")
		}
	}
	now := time.Now().UTC()
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`UPDATE environment_artifact_observations SET epistemic_state=?, updated_at=?
		WHERE environment_id=? AND id=? AND status=? AND epistemic_state=?`,
		toState, now, environmentID, observationID, ObservationStatusActive, obs.EpistemicState)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, errors.New("observation changed during review")
	}
	if _, err := tx.Exec(`INSERT INTO environment_observation_reviews
		(id, observation_id, environment_id, from_state, to_state, evidence_ref, note, actor, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		uuid.NewString(), observationID, environmentID, obs.EpistemicState, toState, evidenceRef, note, actor, now); err != nil {
		return nil, err
	}
	detail, _ := json.Marshal(map[string]string{"from": obs.EpistemicState, "to": toState, "evidence_ref": evidenceRef, "note": note})
	if err := db.insertEnvironmentAudit(tx, environmentID, actor, "observation.reviewed", observationID, string(detail), now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return db.GetEnvironmentObservation(environmentID, observationID)
}

func (db *DB) ListObservationReviews(environmentID, observationID string, limit int) ([]*ObservationReview, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := db.Query(`SELECT id, observation_id, environment_id, from_state, to_state, COALESCE(evidence_ref,''),
		COALESCE(note,''), actor, created_at FROM environment_observation_reviews
		WHERE environment_id=? AND observation_id=? ORDER BY created_at DESC LIMIT ?`,
		strings.TrimSpace(environmentID), strings.TrimSpace(observationID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ObservationReview
	for rows.Next() {
		r := &ObservationReview{}
		if err := rows.Scan(&r.ID, &r.ObservationID, &r.EnvironmentID, &r.FromState, &r.ToState, &r.EvidenceRef, &r.Note, &r.Actor, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (db *DB) linkEndpointExists(environmentID, kind, id string) error {
	switch strings.TrimSpace(kind) {
	case "artifact":
		_, err := db.GetEnvironmentArtifact(environmentID, id)
		return err
	case "observation":
		_, err := db.GetEnvironmentObservation(environmentID, id)
		return err
	default:
		return errors.New("link endpoint kind must be artifact or observation")
	}
}

// CreateKnowledgeLink connects two environment-owned endpoints. The link is
// itself epistemic; an inferred link does not promote either endpoint.
func (db *DB) CreateKnowledgeLink(environmentID string, in CreateKnowledgeLinkInput, actor string) (*KnowledgeLink, error) {
	environmentID = strings.TrimSpace(environmentID)
	in.FromKind = strings.ToLower(strings.TrimSpace(in.FromKind))
	in.ToKind = strings.ToLower(strings.TrimSpace(in.ToKind))
	in.FromID = strings.TrimSpace(in.FromID)
	in.ToID = strings.TrimSpace(in.ToID)
	in.Relation = sanitizeObservationField("relation", in.Relation, 128)
	in.Epistemic = strings.ToUpper(strings.TrimSpace(in.Epistemic))
	in.Note = sanitizeObservationField("note", in.Note, 1000)
	actor = strings.TrimSpace(actor)
	if in.FromID == "" || in.ToID == "" || in.Relation == "" {
		return nil, errors.New("from, to and relation are required")
	}
	if in.FromKind == in.ToKind && in.FromID == in.ToID {
		return nil, errors.New("a link needs two distinct endpoints")
	}
	if in.Epistemic == "" {
		in.Epistemic = KnowledgeLinkObserved
	}
	switch in.Epistemic {
	case KnowledgeLinkObserved, KnowledgeLinkInferred, KnowledgeLinkHypothesis:
	default:
		return nil, errors.New("link state must be OBSERVED, INFERRED or HYPOTHESIS")
	}
	if in.Confidence <= 0 {
		in.Confidence = 0.5
	}
	if in.Confidence > 1 {
		in.Confidence = 1
	}
	if err := db.linkEndpointExists(environmentID, in.FromKind, in.FromID); err != nil {
		return nil, fmt.Errorf("from endpoint: %w", err)
	}
	if err := db.linkEndpointExists(environmentID, in.ToKind, in.ToID); err != nil {
		return nil, fmt.Errorf("to endpoint: %w", err)
	}
	now := time.Now().UTC()
	link := &KnowledgeLink{
		ID: uuid.NewString(), EnvironmentID: environmentID, FromKind: in.FromKind, FromID: in.FromID,
		ToKind: in.ToKind, ToID: in.ToID, Relation: in.Relation, Epistemic: in.Epistemic,
		Confidence: in.Confidence, Note: in.Note, CreatedBy: actor, CreatedAt: now,
	}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO environment_knowledge_links
		(id, environment_id, from_kind, from_id, to_kind, to_id, relation, epistemic_state, confidence, note, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		link.ID, environmentID, in.FromKind, in.FromID, in.ToKind, in.ToID, in.Relation, in.Epistemic, in.Confidence, in.Note, actor, now); err != nil {
		return nil, err
	}
	detail, _ := json.Marshal(map[string]string{"from": in.FromKind + ":" + in.FromID, "to": in.ToKind + ":" + in.ToID, "relation": in.Relation, "state": in.Epistemic})
	if err := db.insertEnvironmentAudit(tx, environmentID, actor, "knowledge.link_created", link.ID, string(detail), now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return link, nil
}

func (db *DB) ListKnowledgeLinks(environmentID string, limit int) ([]*KnowledgeLink, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := db.Query(`SELECT id, environment_id, from_kind, from_id, to_kind, to_id, relation, epistemic_state,
		confidence, COALESCE(note,''), created_by, created_at FROM environment_knowledge_links
		WHERE environment_id=? ORDER BY created_at DESC LIMIT ?`, strings.TrimSpace(environmentID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*KnowledgeLink
	for rows.Next() {
		l := &KnowledgeLink{}
		if err := rows.Scan(&l.ID, &l.EnvironmentID, &l.FromKind, &l.FromID, &l.ToKind, &l.ToID, &l.Relation,
			&l.Epistemic, &l.Confidence, &l.Note, &l.CreatedBy, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}
