package database

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

// Environment is the independent persistence boundary that work accumulates into.
//
// It outlives conversations, agents, and models. A conversation is a temporary
// interaction attached through environment_conversations; a project is an
// organizational link through environment_projects. Both are optional and neither
// defines the environment's lifecycle.
//
// ProjectID and ConversationID are retained as legacy origin metadata:
//   - ProjectID is set when the environment was first materialized for a project.
//   - ConversationID is set when the environment was first materialized for an
//     unbound conversation. New conversations attach through the link table instead.
type Environment struct {
	ID             string    `json:"id"`
	OwnerID        string    `json:"owner_user_id,omitempty"`
	Name           string    `json:"name"`
	Description    string    `json:"description,omitempty"`
	Status         string    `json:"status"` // active | archived
	ProjectID      string    `json:"project_id,omitempty"`
	ConversationID string    `json:"conversation_id,omitempty"`
	Projects       []string  `json:"project_ids,omitempty"`
	Conversations  []string  `json:"active_conversation_ids,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// EnvironmentConversation records an explicit attachment. The environment survives
// detaching or deleting the conversation.
type EnvironmentConversation struct {
	ID             string     `json:"id"`
	EnvironmentID  string     `json:"environment_id"`
	ConversationID string     `json:"conversation_id"`
	Title          string     `json:"title,omitempty"`
	AttachedBy     string     `json:"attached_by,omitempty"`
	AttachedAt     time.Time  `json:"attached_at"`
	DetachedAt     *time.Time `json:"detached_at,omitempty"`
	Active         bool       `json:"active"`
}

var (
	ErrEnvironmentNotFound           = errors.New("environment not found")
	ErrEnvironmentConversationAbsent = errors.New("conversation is not attached to an environment")
)

func (db *DB) initEnvironments() error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS environments (
		id TEXT PRIMARY KEY,
		owner_user_id TEXT,
		name TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'active',
		project_id TEXT,
		conversation_id TEXT,
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL)`)
	if err != nil {
		return err
	}
	if err := db.backfillEnvironmentLinks(); err != nil {
		return err
	}
	if err := db.initEnvironmentGovernance(); err != nil {
		return err
	}
	if err := db.initEnvironmentArtifacts(); err != nil {
		return err
	}
	if err := db.initEnvironmentObservations(); err != nil {
		return err
	}
	if err := db.initEnvironmentKnowledge(); err != nil {
		return err
	}
	if err := db.initEnvironmentWork(); err != nil {
		return err
	}
	if err := db.initEnvironmentEgress(); err != nil {
		return err
	}
	if err := db.initEnvironmentEgressEvidence(); err != nil {
		return err
	}
	return db.backfillAllEnvironmentState()
}

// backfillEnvironmentLinks registers legacy project/conversation environments in the
// link tables and attaches existing conversations that already have an environment.
func (db *DB) backfillEnvironmentLinks() error {
	if _, err := db.Exec(`INSERT OR IGNORE INTO environment_projects (environment_id, project_id, linked_at)
		SELECT e.id, e.project_id, e.created_at FROM environments e
		JOIN projects p ON p.id = e.project_id
		WHERE e.project_id IS NOT NULL`); err != nil {
		return err
	}
	if err := db.createMissingProjectEnvironments(); err != nil {
		return err
	}
	if _, err := db.Exec(`INSERT OR IGNORE INTO environment_conversations (id, environment_id, conversation_id, attached_at)
		SELECT lower(hex(randomblob(16))), e.id, e.conversation_id, e.created_at FROM environments e
		WHERE e.conversation_id IS NOT NULL
		AND EXISTS (SELECT 1 FROM conversations c WHERE c.id = e.conversation_id)`); err != nil {
		return err
	}
	if err := db.attachAllBoundConversations(); err != nil {
		return err
	}
	return db.attachAllLegacyConversationEnvironments()
}

// createMissingProjectEnvironments gives every project a canonical environment
// identity. A project is a link into an environment, not the environment itself.
func (db *DB) createMissingProjectEnvironments() error {
	rows, err := db.Query(`SELECT p.id FROM projects p
		WHERE NOT EXISTS (SELECT 1 FROM environment_projects ep WHERE ep.project_id = p.id)`)
	if err != nil {
		return err
	}
	var projectIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		projectIDs = append(projectIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, projectID := range projectIDs {
		if _, err := db.getOrCreateProjectEnvironment(projectID); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) attachAllBoundConversations() error {
	rows, err := db.Query(`SELECT c.id, ep.environment_id
		FROM conversations c
		JOIN environment_projects ep ON ep.project_id = c.project_id
		LEFT JOIN environment_conversations ec ON ec.conversation_id = c.id AND ec.detached_at IS NULL
		WHERE c.project_id IS NOT NULL AND ec.id IS NULL`)
	if err != nil {
		return err
	}
	type pair struct{ conversationID, environmentID string }
	var pairs []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.conversationID, &p.environmentID); err != nil {
			rows.Close()
			return err
		}
		pairs = append(pairs, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, p := range pairs {
		if _, err := db.Exec(`INSERT OR IGNORE INTO environment_conversations (id, environment_id, conversation_id, attached_at) VALUES (?,?,?,?)`,
			uuid.NewString(), p.environmentID, p.conversationID, time.Now().UTC()); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) attachAllLegacyConversationEnvironments() error {
	rows, err := db.Query(`SELECT e.id, e.conversation_id
		FROM environments e
		LEFT JOIN environment_conversations ec ON ec.conversation_id = e.conversation_id AND ec.detached_at IS NULL
		WHERE e.conversation_id IS NOT NULL AND ec.id IS NULL
		AND EXISTS (SELECT 1 FROM conversations c WHERE c.id = e.conversation_id)`)
	if err != nil {
		return err
	}
	type pair struct{ environmentID, conversationID string }
	var pairs []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.environmentID, &p.conversationID); err != nil {
			rows.Close()
			return err
		}
		pairs = append(pairs, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, p := range pairs {
		if _, err := db.Exec(`INSERT OR IGNORE INTO environment_conversations (id, environment_id, conversation_id, attached_at) VALUES (?,?,?,?)`,
			uuid.NewString(), p.environmentID, p.conversationID, time.Now().UTC()); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) backfillAllEnvironmentState() error {
	rows, err := db.Query(`SELECT id FROM environments`)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, id := range ids {
		if err := db.backfillEnvironmentOwnership(id); err != nil {
			return err
		}
	}
	return nil
}

// backfillEnvironmentOwnership stamps legacy rows that belong to this environment.
// It is idempotent and only fills NULL ownership; it never moves state between
// environments.
func (db *DB) backfillEnvironmentOwnership(environmentID string) error {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil
	}
	updates := []string{
		`UPDATE tool_executions SET environment_id = ? WHERE environment_id IS NULL
			AND conversation_id IN (SELECT conversation_id FROM environment_conversations WHERE environment_id = ? AND detached_at IS NULL)`,
		`UPDATE attack_chain_nodes SET environment_id = ? WHERE environment_id IS NULL
			AND conversation_id IN (SELECT conversation_id FROM environment_conversations WHERE environment_id = ? AND detached_at IS NULL)`,
		`UPDATE attack_chain_edges SET environment_id = ? WHERE environment_id IS NULL
			AND (conversation_id IN (SELECT conversation_id FROM environment_conversations WHERE environment_id = ? AND detached_at IS NULL)
				OR source_node_id IN (SELECT id FROM attack_chain_nodes WHERE environment_id = ?))`,
		`UPDATE engagements SET environment_id = ? WHERE environment_id IS NULL
			AND project_id IN (SELECT project_id FROM environment_projects WHERE environment_id = ?)`,
		`UPDATE project_facts SET environment_id = ? WHERE environment_id IS NULL
			AND project_id IN (SELECT project_id FROM environment_projects WHERE environment_id = ?)`,
		`UPDATE project_fact_edges SET environment_id = ? WHERE environment_id IS NULL
			AND project_id IN (SELECT project_id FROM environment_projects WHERE environment_id = ?)`,
		`UPDATE assets SET environment_id = ? WHERE environment_id IS NULL
			AND project_id IN (SELECT project_id FROM environment_projects WHERE environment_id = ?)`,
		`UPDATE investigations SET environment_id = ? WHERE environment_id IS NULL
			AND (conversation_id IN (SELECT conversation_id FROM environment_conversations WHERE environment_id = ? AND detached_at IS NULL)
				OR project_id IN (SELECT project_id FROM environment_projects WHERE environment_id = ?))`,
		`UPDATE evidence SET environment_id = ? WHERE environment_id IS NULL
			AND (engagement_id IN (SELECT id FROM engagements WHERE environment_id = ?)
				OR tool_execution_id IN (SELECT id FROM tool_executions WHERE environment_id = ?))`,
		`UPDATE hypotheses SET environment_id = ? WHERE environment_id IS NULL
			AND engagement_id IN (SELECT id FROM engagements WHERE environment_id = ?)`,
		`UPDATE vulnerabilities SET environment_id = ? WHERE environment_id IS NULL
			AND (project_id IN (SELECT project_id FROM environment_projects WHERE environment_id = ?)
				OR conversation_id IN (SELECT conversation_id FROM environment_conversations WHERE environment_id = ? AND detached_at IS NULL))`,
	}
	for _, q := range updates {
		args := make([]any, 0, 3)
		for i := 0; i < strings.Count(q, "?"); i++ {
			args = append(args, environmentID)
		}
		if _, err := db.Exec(q, args...); err != nil {
			return err
		}
	}
	return nil
}

// CreateEnvironment creates an environment that exists independently of any
// project or conversation. The owner is recorded as an owner member.
func (db *DB) CreateEnvironment(ownerID, name, description string) (*Environment, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("environment name is required")
	}
	ownerID = strings.TrimSpace(ownerID)
	now := time.Now().UTC()
	id := uuid.NewString()
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO environments (id, owner_user_id, name, description, status, created_at, updated_at) VALUES (?,?,?,?, 'active', ?, ?)`,
		id, nullIfEmpty(ownerID), name, strings.TrimSpace(description), now, now); err != nil {
		return nil, err
	}
	if ownerID != "" {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO environment_members (environment_id, user_id, role, created_at) VALUES (?,?, 'owner', ?)`,
			id, ownerID, now); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	db.seedDefaultPolicy(id)
	return db.GetEnvironment(id)
}

// LinkProjectToEnvironment associates an existing project with an existing
// environment without moving or re-creating either one. This is how an
// investigation that accumulated state in a project-less environment can later
// become project-scoped while keeping its artifacts and history. A project can
// link to one environment (idx_environment_projects_project).
func (db *DB) LinkProjectToEnvironment(environmentID, projectID string) error {
	environmentID = strings.TrimSpace(environmentID)
	projectID = strings.TrimSpace(projectID)
	if environmentID == "" || projectID == "" {
		return errors.New("environment_id and project_id are required")
	}
	if _, err := db.GetEnvironment(environmentID); err != nil {
		return err
	}
	if _, err := db.GetProject(projectID); err != nil {
		return err
	}
	now := time.Now().UTC()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var linkedEnvironment string
	err = tx.QueryRow(`SELECT environment_id FROM environment_projects WHERE project_id = ?`, projectID).Scan(&linkedEnvironment)
	if err == nil && linkedEnvironment != environmentID {
		return fmt.Errorf("project %s is already linked to environment %s", projectID, linkedEnvironment)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO environment_projects (environment_id, project_id, linked_at) VALUES (?,?,?)`,
		environmentID, projectID, now); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE environments SET project_id = COALESCE(NULLIF(project_id, ''), ?), updated_at = ? WHERE id = ?`,
		projectID, now, environmentID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE environment_artifacts SET project_id = ? WHERE environment_id = ? AND COALESCE(project_id, '') = ''`,
		projectID, environmentID); err != nil {
		return err
	}
	return tx.Commit()
}

func (db *DB) seedDefaultPolicy(environmentID string) {
	if db.environmentPolicyDefaults == nil {
		return
	}
	if _, err := db.EnsureDefaultPolicy(environmentID, *db.environmentPolicyDefaults); err != nil && db.logger != nil {
		db.logger.Warn("seedDefaultPolicy failed", zap.String("env", environmentID), zap.Error(err))
	}
}

// ResolveEnvironmentForConversation returns the environment a conversation is
// actively attached to. A conversation with no attachment gets one: its project's
// environment when bound, otherwise a new independent environment. The environment
// is attached to the conversation; it is never owned by it.
func (db *DB) ResolveEnvironmentForConversation(conversationID string) (*Environment, error) {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return nil, errors.New("conversation_id is required")
	}
	if env, err := db.activeEnvironmentForConversation(conversationID); err == nil {
		db.seedDefaultPolicy(env.ID)
		return env, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	conv, err := db.GetConversation(conversationID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(conv.ProjectID) != "" {
		env, perr := db.getOrCreateProjectEnvironment(conv.ProjectID)
		if perr != nil {
			return nil, perr
		}
		if _, aerr := db.AttachConversationToEnvironment(conv.ID, env.ID, db.conversationOwner(conv.ID)); aerr != nil {
			return nil, aerr
		}
		return db.GetEnvironment(env.ID)
	}
	env, err := db.getOrCreateConversationEnvironment(conv)
	if err != nil {
		return nil, err
	}
	if _, err := db.AttachConversationToEnvironment(conv.ID, env.ID, db.conversationOwner(conv.ID)); err != nil {
		return nil, err
	}
	return db.GetEnvironment(env.ID)
}

func (db *DB) conversationOwner(conversationID string) string {
	var owner sql.NullString
	if err := db.QueryRow(`SELECT owner_user_id FROM conversations WHERE id = ?`, conversationID).Scan(&owner); err != nil {
		return ""
	}
	return strings.TrimSpace(owner.String)
}

func (db *DB) activeEnvironmentForConversation(conversationID string) (*Environment, error) {
	var e Environment
	var created, updated string
	err := db.QueryRow(`SELECT e.id, COALESCE(e.owner_user_id,''), e.name, COALESCE(e.description,''), e.status,
			COALESCE(e.project_id,''), COALESCE(e.conversation_id,''), e.created_at, e.updated_at
		FROM environment_conversations ec
		JOIN environments e ON e.id = ec.environment_id
		WHERE ec.conversation_id = ? AND ec.detached_at IS NULL
		ORDER BY ec.attached_at DESC LIMIT 1`, strings.TrimSpace(conversationID)).
		Scan(&e.ID, &e.OwnerID, &e.Name, &e.Description, &e.Status, &e.ProjectID, &e.ConversationID, &created, &updated)
	if err != nil {
		return nil, err
	}
	// Hydrate the relationship views the same way GetEnvironment does; the fast
	// attach path must not hand callers an environment whose links look empty.
	return db.GetEnvironment(e.ID)
}

func (db *DB) primaryProjectID(environmentID, legacyProjectID string) string {
	if strings.TrimSpace(legacyProjectID) != "" {
		return strings.TrimSpace(legacyProjectID)
	}
	var projectID string
	if err := db.QueryRow(`SELECT project_id FROM environment_projects WHERE environment_id = ? ORDER BY linked_at LIMIT 1`, environmentID).Scan(&projectID); err == nil {
		return strings.TrimSpace(projectID)
	}
	return ""
}

// GetEnvironment returns an environment by its own ID.
func (db *DB) GetEnvironment(environmentID string) (*Environment, error) {
	var e Environment
	var created, updated string
	err := db.QueryRow(`SELECT id, COALESCE(owner_user_id,''), name, COALESCE(description,''), status,
			COALESCE(project_id,''), COALESCE(conversation_id,''), created_at, updated_at
		FROM environments WHERE id = ?`, strings.TrimSpace(environmentID)).
		Scan(&e.ID, &e.OwnerID, &e.Name, &e.Description, &e.Status, &e.ProjectID, &e.ConversationID, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnvironmentNotFound
	}
	if err != nil {
		return nil, err
	}
	e.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	e.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	e.ProjectID = db.primaryProjectID(e.ID, e.ProjectID)
	e.Projects = db.environmentProjectIDs(e.ID)
	e.Conversations = db.environmentConversationIDs(e.ID)
	return &e, nil
}

// ListEnvironments returns environments (default: active), newest first.
func (db *DB) ListEnvironments(status string) ([]*Environment, error) {
	if strings.TrimSpace(status) == "" {
		status = "active"
	}
	rows, err := db.Query(`SELECT e.id, COALESCE(e.owner_user_id,''), e.name, COALESCE(e.description,''), e.status,
			COALESCE(e.project_id,''), COALESCE(e.conversation_id,''), e.created_at, e.updated_at
		FROM environments e WHERE e.status = ? ORDER BY e.updated_at DESC LIMIT 500`, status)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Environment
	for rows.Next() {
		var e Environment
		var created, updated string
		if err := rows.Scan(&e.ID, &e.OwnerID, &e.Name, &e.Description, &e.Status, &e.ProjectID, &e.ConversationID, &created, &updated); err != nil {
			return nil, err
		}
		e.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		e.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		e.ProjectID = db.primaryProjectID(e.ID, e.ProjectID)
		out = append(out, &e)
	}
	return out, rows.Err()
}

// ListEnvironmentsForUser returns environments visible to the caller through
// ownership, membership, a linked project, or an attached conversation.
func (db *DB) ListEnvironmentsForUser(status, userID, scope string) ([]*Environment, error) {
	envs, err := db.ListEnvironments(status)
	if err != nil {
		return nil, err
	}
	visible := make([]*Environment, 0, len(envs))
	for _, e := range envs {
		if db.EnvironmentAccessibleBy(e.ID, userID, scope) {
			visible = append(visible, e)
		}
	}
	return visible, nil
}

// EnvironmentAccessibleBy checks every path through which a caller may reach an
// environment: explicit membership, ownership, project access, or access to an
// attached conversation.
func (db *DB) EnvironmentAccessibleBy(environmentID, userID, scope string) bool {
	userID = strings.TrimSpace(userID)
	environmentID = strings.TrimSpace(environmentID)
	if userID == "" || environmentID == "" {
		return false
	}
	if scope == RBACScopeAll {
		return true
	}
	var owner string
	if err := db.QueryRow(`SELECT COALESCE(owner_user_id,'') FROM environments WHERE id = ?`, environmentID).Scan(&owner); err != nil {
		return false
	}
	if strings.TrimSpace(owner) != "" && strings.TrimSpace(owner) == userID {
		return true
	}
	var members int
	if err := db.QueryRow(`SELECT COUNT(*) FROM environment_members WHERE environment_id = ? AND user_id = ?`, environmentID, userID).Scan(&members); err == nil && members > 0 {
		return true
	}
	rows, err := db.Query(`SELECT project_id FROM environment_projects WHERE environment_id = ?`, environmentID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var projectID string
			if rows.Scan(&projectID) == nil && db.UserCanAccessResource(userID, scope, "project", strings.TrimSpace(projectID)) {
				return true
			}
		}
	}
	convRows, err := db.Query(`SELECT conversation_id FROM environment_conversations WHERE environment_id = ? AND detached_at IS NULL`, environmentID)
	if err == nil {
		defer convRows.Close()
		for convRows.Next() {
			var conversationID string
			if convRows.Scan(&conversationID) == nil && db.UserCanAccessResource(userID, scope, "conversation", strings.TrimSpace(conversationID)) {
				return true
			}
		}
	}
	// An environment with an owner but no member row, project link or active
	// attachment is still private: ownership was checked above. It is not a
	// shared environment merely because nothing else links to it.
	return false
}

// EnvironmentRole returns the stored role for a member: owner, editor, viewer,
// or "" when the user is not an explicit member.
func (db *DB) EnvironmentRole(environmentID, userID string) string {
	environmentID = strings.TrimSpace(environmentID)
	userID = strings.TrimSpace(userID)
	if environmentID == "" || userID == "" {
		return ""
	}
	var role string
	if err := db.QueryRow(`SELECT role FROM environment_members WHERE environment_id = ? AND user_id = ?`, environmentID, userID).Scan(&role); err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(role))
}

// UserCanManageEnvironment reports whether a caller may change an environment's
// attachments: its owner, an owner/editor member, or a writer on a linked
// project. A viewer member can read but not change the environment.
func (db *DB) UserCanManageEnvironment(environmentID, userID, scope string) bool {
	environmentID = strings.TrimSpace(environmentID)
	userID = strings.TrimSpace(userID)
	if environmentID == "" || userID == "" {
		return false
	}
	if scope == RBACScopeAll {
		return true
	}
	if !db.EnvironmentAccessibleBy(environmentID, userID, scope) {
		return false
	}
	switch db.EnvironmentRole(environmentID, userID) {
	case "owner", "editor":
		return true
	case "viewer":
		// A viewer remains read-only unless a linked project grants project write.
	}
	rows, err := db.Query(`SELECT project_id FROM environment_projects WHERE environment_id = ?`, environmentID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var projectID string
			if rows.Scan(&projectID) == nil && db.UserCanAccessResource(userID, scope, "project", strings.TrimSpace(projectID)) {
				return true
			}
		}
	}
	return false
}

// AttachConversationToEnvironment explicitly binds a conversation to an
// environment, detaching any prior active attachment. The environment is unaffected.
func (db *DB) AttachConversationToEnvironment(conversationID, environmentID, attachedBy string) (*EnvironmentConversation, error) {
	conversationID = strings.TrimSpace(conversationID)
	environmentID = strings.TrimSpace(environmentID)
	attachedBy = strings.TrimSpace(attachedBy)
	if conversationID == "" || environmentID == "" {
		return nil, errors.New("conversation_id and environment_id are required")
	}
	var exists int
	if err := db.QueryRow(`SELECT COUNT(*) FROM conversations WHERE id = ?`, conversationID).Scan(&exists); err != nil {
		return nil, err
	}
	if exists == 0 {
		return nil, errors.New("conversation not found")
	}
	if _, err := db.GetEnvironment(environmentID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	attachmentID := uuid.NewString()
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE environment_conversations SET detached_at = ? WHERE conversation_id = ? AND detached_at IS NULL`, now, conversationID); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT INTO environment_conversations (id, environment_id, conversation_id, attached_by, attached_at) VALUES (?,?,?,?,?)`,
		attachmentID, environmentID, conversationID, nullIfEmpty(attachedBy), now); err != nil {
		return nil, err
	}
	if attachedBy != "" {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO environment_members (environment_id, user_id, role, created_at) VALUES (?,?, 'editor', ?)`,
			environmentID, attachedBy, now); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(`UPDATE environments SET updated_at = ? WHERE id = ?`, now, environmentID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &EnvironmentConversation{ID: attachmentID, EnvironmentID: environmentID, ConversationID: conversationID, AttachedBy: attachedBy, AttachedAt: now, Active: true}, nil
}

// DetachConversationFromEnvironment ends the active attachment. The environment and
// all state accumulated inside it remain.
func (db *DB) DetachConversationFromEnvironment(conversationID string) error {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return errors.New("conversation_id is required")
	}
	res, err := db.Exec(`UPDATE environment_conversations SET detached_at = ? WHERE conversation_id = ? AND detached_at IS NULL`, time.Now().UTC(), conversationID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrEnvironmentConversationAbsent
	}
	return nil
}

// ListEnvironmentConversations lists attachments, newest first. activeOnly keeps
// only current attachments.
func (db *DB) ListEnvironmentConversations(environmentID string, activeOnly bool) ([]*EnvironmentConversation, error) {
	query := `SELECT ec.id, ec.environment_id, ec.conversation_id, COALESCE(c.title,''), COALESCE(ec.attached_by,''), ec.attached_at, ec.detached_at
		FROM environment_conversations ec LEFT JOIN conversations c ON c.id = ec.conversation_id
		WHERE ec.environment_id = ?`
	if activeOnly {
		query += ` AND ec.detached_at IS NULL`
	}
	query += ` ORDER BY ec.attached_at DESC`
	rows, err := db.Query(query, strings.TrimSpace(environmentID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EnvironmentConversation
	for rows.Next() {
		var a EnvironmentConversation
		var attached, detached sql.NullString
		if err := rows.Scan(&a.ID, &a.EnvironmentID, &a.ConversationID, &a.Title, &a.AttachedBy, &attached, &detached); err != nil {
			return nil, err
		}
		a.AttachedAt, _ = time.Parse(time.RFC3339Nano, attached.String)
		if detached.Valid && detached.String != "" {
			t, _ := time.Parse(time.RFC3339Nano, detached.String)
			a.DetachedAt = &t
		}
		a.Active = !detached.Valid || detached.String == ""
		out = append(out, &a)
	}
	return out, rows.Err()
}

func (db *DB) environmentProjectIDs(environmentID string) []string {
	rows, err := db.Query(`SELECT project_id FROM environment_projects WHERE environment_id = ? ORDER BY linked_at`, environmentID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			out = append(out, id)
		}
	}
	return out
}

func (db *DB) environmentConversationIDs(environmentID string) []string {
	rows, err := db.Query(`SELECT conversation_id FROM environment_conversations WHERE environment_id = ? AND detached_at IS NULL ORDER BY attached_at`, environmentID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			out = append(out, id)
		}
	}
	return out
}

// environmentIDForProject returns (creating if necessary) the environment a project
// is linked to. Used when stamping new durable state.
func (db *DB) environmentIDForProject(projectID string) string {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return ""
	}
	env, err := db.getOrCreateProjectEnvironment(projectID)
	if err != nil {
		return ""
	}
	return env.ID
}

// EnvironmentIDForProject resolves (creating if necessary) the environment a
// project belongs to. Producers that only know a project (webshell connections,
// C2 sessions) use it to stamp durable output.
func (db *DB) EnvironmentIDForProject(projectID string) string {
	return db.environmentIDForProject(projectID)
}

// environmentIDForConversation resolves the environment an execution or produced
// record belongs to. A conversation is attached to an environment, never the owner.
func (db *DB) environmentIDForConversation(conversationID string) string {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return ""
	}
	env, err := db.ResolveEnvironmentForConversation(conversationID)
	if err != nil {
		return ""
	}
	return env.ID
}

// EngagementEnvironmentID returns the environment an engagement belongs to.
func (db *DB) EngagementEnvironmentID(engagementID string) string {
	return db.environmentIDForEngagement(engagementID)
}

func (db *DB) environmentIDForEngagement(engagementID string) string {
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return ""
	}
	var envID string
	if err := db.QueryRow(`SELECT COALESCE(environment_id,'') FROM engagements WHERE id = ?`, engagementID).Scan(&envID); err != nil {
		return ""
	}
	return strings.TrimSpace(envID)
}

func (db *DB) environmentIDForToolExecution(toolExecutionID string) string {
	toolExecutionID = strings.TrimSpace(toolExecutionID)
	if toolExecutionID == "" {
		return ""
	}
	var envID, conversationID string
	if err := db.QueryRow(`SELECT COALESCE(environment_id,''), COALESCE(conversation_id,'') FROM tool_executions WHERE id = ?`, toolExecutionID).Scan(&envID, &conversationID); err != nil {
		return ""
	}
	if strings.TrimSpace(envID) != "" {
		return strings.TrimSpace(envID)
	}
	return db.environmentIDForConversation(conversationID)
}

func (db *DB) environmentIDForEvidence(engagementID, toolExecutionID string) string {
	if envID := db.environmentIDForEngagement(engagementID); envID != "" {
		return envID
	}
	return db.environmentIDForToolExecution(toolExecutionID)
}

func (db *DB) getOrCreateProjectEnvironment(projectID string) (*Environment, error) {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil, errors.New("project_id is required")
	}
	var e Environment
	var created, updated string
	err := db.QueryRow(`SELECT e.id, COALESCE(e.owner_user_id,''), e.name, COALESCE(e.description,''), e.status,
			COALESCE(e.project_id,''), COALESCE(e.conversation_id,''), e.created_at, e.updated_at
		FROM environment_projects ep JOIN environments e ON e.id = ep.environment_id
		WHERE ep.project_id = ?`, projectID).
		Scan(&e.ID, &e.OwnerID, &e.Name, &e.Description, &e.Status, &e.ProjectID, &e.ConversationID, &created, &updated)
	if err == nil {
		e.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		e.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		e.ProjectID = projectID
		return &e, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	err = db.QueryRow(`SELECT id, COALESCE(owner_user_id,''), name, COALESCE(description,''), status,
			COALESCE(project_id,''), COALESCE(conversation_id,''), created_at, updated_at
		FROM environments WHERE project_id = ?`, projectID).
		Scan(&e.ID, &e.OwnerID, &e.Name, &e.Description, &e.Status, &e.ProjectID, &e.ConversationID, &created, &updated)
	if err == nil {
		e.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		e.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		if _, lerr := db.Exec(`INSERT OR IGNORE INTO environment_projects (environment_id, project_id, linked_at) VALUES (?,?,?)`,
			e.ID, projectID, time.Now().UTC()); lerr != nil {
			return nil, lerr
		}
		e.ProjectID = projectID
		return &e, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	p, perr := db.GetProject(projectID)
	if perr != nil {
		return nil, perr
	}
	var ownerID string
	_ = db.QueryRow(`SELECT COALESCE(owner_user_id,'') FROM projects WHERE id = ?`, projectID).Scan(&ownerID)
	now := time.Now().UTC()
	e = Environment{ID: uuid.NewString(), OwnerID: strings.TrimSpace(ownerID), Name: p.Name, Description: p.Description, Status: p.Status, ProjectID: p.ID, CreatedAt: now, UpdatedAt: now}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO environments (id, owner_user_id, name, description, status, project_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)`,
		e.ID, nullIfEmpty(e.OwnerID), e.Name, e.Description, e.Status, e.ProjectID, e.CreatedAt, e.UpdatedAt); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO environment_projects (environment_id, project_id, linked_at) VALUES (?,?,?)`, e.ID, projectID, now); err != nil {
		return nil, err
	}
	if e.OwnerID != "" {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO environment_members (environment_id, user_id, role, created_at) VALUES (?,?, 'owner', ?)`, e.ID, e.OwnerID, now); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	db.seedDefaultPolicy(e.ID)
	return &e, nil
}

func (db *DB) getOrCreateConversationEnvironment(conv *Conversation) (*Environment, error) {
	var e Environment
	var created, updated string
	err := db.QueryRow(`SELECT id, COALESCE(owner_user_id,''), name, COALESCE(description,''), status,
			COALESCE(project_id,''), COALESCE(conversation_id,''), created_at, updated_at
		FROM environments WHERE conversation_id = ?`, conv.ID).
		Scan(&e.ID, &e.OwnerID, &e.Name, &e.Description, &e.Status, &e.ProjectID, &e.ConversationID, &created, &updated)
	if err == nil {
		e.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		e.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		return &e, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	name := strings.TrimSpace(conv.Title)
	if name == "" {
		name = "Conversation environment"
	}
	owner := db.conversationOwner(conv.ID)
	now := time.Now().UTC()
	e = Environment{ID: uuid.NewString(), OwnerID: owner, Name: name, Status: "active", ConversationID: conv.ID, CreatedAt: now, UpdatedAt: now}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO environments (id, owner_user_id, name, description, status, conversation_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)`,
		e.ID, nullIfEmpty(e.OwnerID), e.Name, e.Description, e.Status, e.ConversationID, e.CreatedAt, e.UpdatedAt); err != nil {
		return nil, err
	}
	if owner != "" {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO environment_members (environment_id, user_id, role, created_at) VALUES (?,?, 'owner', ?)`, e.ID, owner, now); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	db.seedDefaultPolicy(e.ID)
	return &e, nil
}

// EnvironmentSummary is an at-a-glance view of an environment's state across the five
// domains. Every count is environment-scoped; legacy rows are stamped by relation first.
type EnvironmentSummary struct {
	Environment Environment `json:"environment"`

	// System Memory
	FactCount int `json:"fact_count"`

	// Knowledge Memory
	EvidenceCount      int `json:"evidence_count"`
	HypothesisCount    int `json:"hypothesis_count"`
	VulnerabilityCount int `json:"vulnerability_count"`
	AttackChainNodes   int `json:"attack_chain_nodes"`

	// Work Memory
	ActiveInvestigations int `json:"active_investigations"`
	RunningPlanSteps     int `json:"running_plan_steps"`
	OpenEngagements      int `json:"open_engagements"`
	OpenObjectives       int `json:"open_objectives"`
	OpenWorkItems        int `json:"open_work_items"`
	ReadyWorkItems       int `json:"ready_work_items"`
	ClaimedWorkItems     int `json:"claimed_work_items"`
	BlockedWorkItems     int `json:"blocked_work_items"`
	DoneWorkItems        int `json:"done_work_items"`
	CompletedOutcomes    int `json:"completed_outcomes"`
	PartialOutcomes      int `json:"partial_outcomes"`
	InconclusiveOutcomes int `json:"inconclusive_outcomes"`
	FailedOutcomes       int `json:"failed_outcomes"`

	// Capabilities
	ToolExecutionCount int `json:"tool_execution_count"`

	// Governance
	ActiveBudgetTokens int `json:"active_budget_tokens,omitempty"`
}

// GetEnvironmentSummary returns the five-domain summary for an environment.
func (db *DB) GetEnvironmentSummary(environmentID string) (*EnvironmentSummary, error) {
	e, err := db.GetEnvironment(environmentID)
	if err != nil {
		return nil, err
	}
	if err := db.backfillEnvironmentOwnership(e.ID); err != nil {
		return nil, err
	}
	s := &EnvironmentSummary{Environment: *e}
	id := e.ID
	db.QueryRow(`SELECT COUNT(*) FROM project_facts WHERE environment_id=? AND confidence IN ('confirmed','tentative')`, id).Scan(&s.FactCount)
	db.QueryRow(`SELECT COUNT(*) FROM evidence WHERE environment_id=?`, id).Scan(&s.EvidenceCount)
	db.QueryRow(`SELECT COUNT(*) FROM hypotheses WHERE environment_id=?`, id).Scan(&s.HypothesisCount)
	db.QueryRow(`SELECT COUNT(*) FROM vulnerabilities WHERE environment_id=?`, id).Scan(&s.VulnerabilityCount)
	db.QueryRow(`SELECT COUNT(*) FROM attack_chain_nodes WHERE environment_id=?`, id).Scan(&s.AttackChainNodes)
	db.QueryRow(`SELECT COUNT(*) FROM investigations WHERE environment_id=? AND status IN ('pending','running')`, id).Scan(&s.ActiveInvestigations)
	db.QueryRow(`SELECT COUNT(*) FROM investigation_plan_steps WHERE investigation_id IN (SELECT id FROM investigations WHERE environment_id=?) AND status='running'`, id).Scan(&s.RunningPlanSteps)
	db.QueryRow(`SELECT COUNT(*) FROM engagements WHERE environment_id=? AND status NOT IN ('done','archived','cancelled')`, id).Scan(&s.OpenEngagements)
	if work, err := db.EnvironmentWorkStats(id); err == nil {
		s.OpenObjectives = work.OpenObjectives
		s.OpenWorkItems = work.OpenWorkItems
		s.ReadyWorkItems = work.ReadyWorkItems
		s.ClaimedWorkItems = work.ClaimedItems
		s.BlockedWorkItems = work.BlockedItems
		s.DoneWorkItems = work.DoneWorkItems
		s.CompletedOutcomes = work.CompletedOutcomes
		s.PartialOutcomes = work.PartialOutcomes
		s.InconclusiveOutcomes = work.InconclusiveOutcomes
		s.FailedOutcomes = work.FailedOutcomes
	}
	db.QueryRow(`SELECT COUNT(*) FROM tool_executions WHERE environment_id=?`, id).Scan(&s.ToolExecutionCount)
	db.QueryRow(`SELECT COALESCE(SUM(budget_tokens),0) FROM investigations WHERE environment_id=? AND status IN ('pending','running') AND budget_tokens > 0`, id).Scan(&s.ActiveBudgetTokens)
	return s, nil
}

// EnvironmentMember is an explicit collaborator on an environment.
type EnvironmentMember struct {
	EnvironmentID string    `json:"environment_id"`
	UserID        string    `json:"user_id"`
	Username      string    `json:"username"`
	DisplayName   string    `json:"display_name,omitempty"`
	Role          string    `json:"role"`
	CreatedAt     time.Time `json:"created_at"`
}

// ListEnvironmentMembers returns the explicit members of an environment. The
// owner is included even when only the legacy environments.owner_user_id column
// records the relationship.
func (db *DB) ListEnvironmentMembers(environmentID string) ([]*EnvironmentMember, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	rows, err := db.Query(`SELECT em.environment_id, em.user_id, COALESCE(u.username,''), COALESCE(u.display_name,''), em.role, em.created_at
		FROM environment_members em
		LEFT JOIN rbac_users u ON u.id = em.user_id
		WHERE em.environment_id = ?
		ORDER BY CASE em.role WHEN 'owner' THEN 0 WHEN 'editor' THEN 1 ELSE 2 END, u.username`, environmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EnvironmentMember
	for rows.Next() {
		m := &EnvironmentMember{}
		var created string
		if err := rows.Scan(&m.EnvironmentID, &m.UserID, &m.Username, &m.DisplayName, &m.Role, &created); err != nil {
			return nil, err
		}
		m.Role = strings.ToLower(strings.TrimSpace(m.Role))
		m.CreatedAt, _ = parseActivityTime(created)
		out = append(out, m)
	}
	return out, rows.Err()
}

// SetEnvironmentMemberRole adds a collaborator or updates their role. The
// environment owner always keeps the owner role.
func (db *DB) SetEnvironmentMemberRole(environmentID, userID, role string) (*EnvironmentMember, error) {
	environmentID = strings.TrimSpace(environmentID)
	userID = strings.TrimSpace(userID)
	role = strings.ToLower(strings.TrimSpace(role))
	if environmentID == "" || userID == "" {
		return nil, errors.New("environment_id and user_id are required")
	}
	switch role {
	case "owner", "editor", "viewer":
	default:
		return nil, errors.New("role must be owner, editor or viewer")
	}
	var owner string
	if err := db.QueryRow(`SELECT COALESCE(owner_user_id,'') FROM environments WHERE id = ?`, environmentID).Scan(&owner); err != nil {
		return nil, err
	}
	if strings.TrimSpace(owner) == userID && role != "owner" {
		return nil, errors.New("the environment owner keeps the owner role")
	}
	var exists int
	if err := db.QueryRow(`SELECT COUNT(*) FROM rbac_users WHERE id = ?`, userID).Scan(&exists); err != nil || exists == 0 {
		return nil, errors.New("user not found")
	}
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO environment_members (environment_id, user_id, role, created_at) VALUES (?,?,?,?)
		ON CONFLICT(environment_id, user_id) DO UPDATE SET role = excluded.role`, environmentID, userID, role, now); err != nil {
		return nil, err
	}
	var member EnvironmentMember
	member.EnvironmentID = environmentID
	member.UserID = userID
	member.Role = role
	member.CreatedAt = now
	if err := db.QueryRow(`SELECT COALESCE(username,''), COALESCE(display_name,'') FROM rbac_users WHERE id = ?`, userID).Scan(&member.Username, &member.DisplayName); err != nil {
		return nil, err
	}
	return &member, nil
}

// RemoveEnvironmentMember revokes explicit membership. The environment owner is
// not removable; ownership must be transferred deliberately instead.
func (db *DB) RemoveEnvironmentMember(environmentID, userID string) error {
	environmentID = strings.TrimSpace(environmentID)
	userID = strings.TrimSpace(userID)
	if environmentID == "" || userID == "" {
		return errors.New("environment_id and user_id are required")
	}
	var owner string
	if err := db.QueryRow(`SELECT COALESCE(owner_user_id,'') FROM environments WHERE id = ?`, environmentID).Scan(&owner); err != nil {
		return err
	}
	if strings.TrimSpace(owner) == userID {
		return errors.New("the environment owner cannot be removed")
	}
	res, err := db.Exec(`DELETE FROM environment_members WHERE environment_id = ? AND user_id = ?`, environmentID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("member not found")
	}
	if _, err := db.invalidateEnvironmentApprovalsForMember(environmentID, userID, "system:membership"); err != nil {
		return err
	}
	return nil
}
