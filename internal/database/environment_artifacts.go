package database

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Environment artifact states. "streaming" means the writer still holds the
// part file; "complete" means the producing process ended normally; "partial"
// means the stream was cut short (cancelled, timed out, truncated or recovered
// after a restart); "failed" means no usable bytes remained.
const (
	EnvironmentArtifactStreaming = "streaming"
	EnvironmentArtifactComplete  = "complete"
	EnvironmentArtifactPartial   = "partial"
	EnvironmentArtifactFailed    = "failed"
)

var ErrEnvironmentArtifactNotFound = errors.New("environment artifact not found")

// EnvironmentArtifact is one streamed tool-output object owned by an
// environment. Content lives on disk; the row holds provenance, type and
// lifecycle state so a dropped conversation or unlinked project cannot delete
// what was already received.
type EnvironmentArtifact struct {
	ID             string     `json:"id"`
	EnvironmentID  string     `json:"environment_id"`
	ProjectID      string     `json:"project_id,omitempty"`
	ConversationID string     `json:"conversation_id,omitempty"`
	ExecutionID    string     `json:"execution_id,omitempty"`
	ToolName       string     `json:"tool_name,omitempty"`
	Title          string     `json:"title,omitempty"`
	Kind           string     `json:"kind"`
	Format         string     `json:"format"`
	Sensitivity    string     `json:"sensitivity"`
	ContentType    string     `json:"content_type"`
	State          string     `json:"state"`
	StoragePath    string     `json:"storage_path,omitempty"`
	ObjectPath     string     `json:"object_path,omitempty"`
	SHA256         string     `json:"sha256,omitempty"`
	Encryption     string     `json:"encryption,omitempty"`
	SizeBytes      int64      `json:"size_bytes"`
	ReceivedBytes  int64      `json:"received_bytes"`
	DurableBytes   int64      `json:"durable_bytes"`
	BytesWritten   int64      `json:"bytes_written"`
	Truncated      bool       `json:"truncated"`
	Error          string     `json:"error,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	CompletedAt    *time.Time `json:"completed_at,omitempty"`
}

// Artifact kind answers "what is this data" independent of how it is encoded.
// The same bytes may be a db_dump in SQL format or a credential_dump in JSON.
const (
	EnvironmentArtifactKindToolOutput  = "tool_output"
	EnvironmentArtifactKindDBDump      = "db_dump"
	EnvironmentArtifactKindCredential  = "credential_dump"
	EnvironmentArtifactKindFileCollect = "file_collection"
	EnvironmentArtifactKindHTTPCapture = "http_capture"
	EnvironmentArtifactKindNetCapture  = "network_capture"
	EnvironmentArtifactKindArchive     = "archive"
	EnvironmentArtifactKindSourceCode  = "source_code"
	EnvironmentArtifactKindReport      = "report"
	EnvironmentArtifactKindUnknown     = "unknown"
)

// Sensitivity is the content's exposure class, used to decide what may leave
// the environment (for example, whether the agent may see raw records).
const (
	EnvironmentArtifactSensitivityPublic     = "public"
	EnvironmentArtifactSensitivityInternal   = "internal"
	EnvironmentArtifactSensitivitySensitive  = "sensitive"
	EnvironmentArtifactSensitivitySecret     = "secret"
	EnvironmentArtifactSensitivityRestricted = "restricted"
)

// EnvironmentArtifactChunk is one sealed, fsynced segment of an artifact stream.
// The chunk row is written only after the bytes are durable on disk, so a
// reader can trust every chunk row that exists.
type EnvironmentArtifactChunk struct {
	ID             string     `json:"id"`
	ArtifactID     string     `json:"artifact_id"`
	Sequence       int        `json:"sequence"`
	Offset         int64      `json:"offset"`
	SizeBytes      int64      `json:"size_bytes"`
	SHA256         string     `json:"sha256"`
	StorageKey     string     `json:"storage_key"`
	DurableAt      time.Time  `json:"durable_at"`
	ConsolidatedAt *time.Time `json:"consolidated_at,omitempty"`
}

// Artifact processing states. Processing is independent of capture: a parser
// failure never changes the artifact's bytes or state.
const (
	EnvironmentArtifactProcessingPending = "pending"
	EnvironmentArtifactProcessingRunning = "running"
	EnvironmentArtifactProcessingDone    = "succeeded"
	EnvironmentArtifactProcessingFailed  = "failed"
)

// EnvironmentArtifactProcessing tracks one parser run over one artifact, so a
// restart can retry it without re-running the producing tool.
type EnvironmentArtifactProcessing struct {
	ID               string     `json:"id"`
	ArtifactID       string     `json:"artifact_id"`
	EnvironmentID    string     `json:"environment_id"`
	Processor        string     `json:"processor"`
	ProcessorVersion string     `json:"processor_version"`
	Status           string     `json:"status"`
	Attempt          int        `json:"attempt"`
	Result           string     `json:"result,omitempty"`
	Error            string     `json:"error,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	StartedAt        *time.Time `json:"started_at,omitempty"`
	CompletedAt      *time.Time `json:"completed_at,omitempty"`
}

func (db *DB) initEnvironmentArtifacts() error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_artifacts (
		id TEXT PRIMARY KEY,
		environment_id TEXT NOT NULL,
		project_id TEXT NOT NULL DEFAULT '',
		conversation_id TEXT NOT NULL DEFAULT '',
		execution_id TEXT NOT NULL DEFAULT '',
		tool_name TEXT NOT NULL DEFAULT '',
		title TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL DEFAULT 'other',
		content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
		state TEXT NOT NULL DEFAULT 'streaming',
		storage_path TEXT NOT NULL DEFAULT '',
		object_path TEXT NOT NULL DEFAULT '',
		sha256 TEXT NOT NULL DEFAULT '',
		encryption TEXT NOT NULL DEFAULT '',
		size_bytes INTEGER NOT NULL DEFAULT 0,
		bytes_written INTEGER NOT NULL DEFAULT 0,
		truncated INTEGER NOT NULL DEFAULT 0,
		error TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL,
		completed_at DATETIME)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_artifacts_env ON environment_artifacts(environment_id, created_at)`); err != nil {
		return err
	}
	if err := db.ensureColumn("environment_artifacts", "object_path", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := db.ensureColumn("environment_artifacts", "encryption", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := db.ensureColumn("environment_artifacts", "format", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := db.ensureColumn("environment_artifacts", "sensitivity", "TEXT NOT NULL DEFAULT 'internal'"); err != nil {
		return err
	}
	if err := db.ensureColumn("environment_artifacts", "received_bytes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := db.ensureColumn("environment_artifacts", "durable_bytes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_artifacts_project ON environment_artifacts(project_id, created_at)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_artifacts_state ON environment_artifacts(state, updated_at)`); err != nil {
		return err
	}
	// One execution can produce stdout plus several files; execution_id is a
	// provenance link, not a uniqueness constraint.
	if _, err := db.Exec(`DROP INDEX IF EXISTS idx_environment_artifacts_execution`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_artifacts_exec ON environment_artifacts(execution_id)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_artifact_chunks (
		id TEXT PRIMARY KEY,
		artifact_id TEXT NOT NULL,
		sequence INTEGER NOT NULL,
		offset INTEGER NOT NULL,
		size_bytes INTEGER NOT NULL,
		sha256 TEXT NOT NULL,
		storage_key TEXT NOT NULL,
		durable_at DATETIME NOT NULL,
		consolidated_at DATETIME,
		UNIQUE(artifact_id, sequence))`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_artifact_processing (
		id TEXT PRIMARY KEY,
		artifact_id TEXT NOT NULL,
		environment_id TEXT NOT NULL,
		processor TEXT NOT NULL,
		processor_version TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'pending',
		attempt INTEGER NOT NULL DEFAULT 0,
		result TEXT NOT NULL DEFAULT '',
		error TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL,
		started_at DATETIME,
		completed_at DATETIME,
		UNIQUE(artifact_id, processor, processor_version))`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_artifact_processing_status ON environment_artifact_processing(status, created_at)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_artifact_relationships (
		id TEXT PRIMARY KEY,
		artifact_id TEXT NOT NULL,
		related_artifact_id TEXT NOT NULL,
		relation TEXT NOT NULL,
		created_at DATETIME NOT NULL,
		UNIQUE(artifact_id, related_artifact_id, relation))`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_artifact_retention (
		artifact_id TEXT PRIMARY KEY,
		retention_class TEXT NOT NULL DEFAULT 'default',
		expires_at DATETIME,
		hold INTEGER NOT NULL DEFAULT 0,
		deleted_at DATETIME,
		updated_at DATETIME NOT NULL)`); err != nil {
		return err
	}
	return nil
}

// BeginEnvironmentArtifact inserts a streaming row before any bytes are written,
// so a crash leaves a durable record pointing at the part file.
func (db *DB) BeginEnvironmentArtifact(a *EnvironmentArtifact) error {
	if a == nil || strings.TrimSpace(a.ID) == "" || strings.TrimSpace(a.EnvironmentID) == "" {
		return errors.New("artifact id and environment_id are required")
	}
	now := time.Now().UTC()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	if a.State == "" {
		a.State = EnvironmentArtifactStreaming
	}
	if a.Kind == "" {
		a.Kind = "other"
	}
	if a.ContentType == "" {
		a.ContentType = "application/octet-stream"
	}
	if a.Format == "" {
		a.Format = "unknown"
	}
	if a.Sensitivity == "" {
		a.Sensitivity = EnvironmentArtifactSensitivityInternal
	}
	_, err := db.Exec(`INSERT INTO environment_artifacts
		(id, environment_id, project_id, conversation_id, execution_id, tool_name, title, kind, format, sensitivity, content_type, state, storage_path, encryption, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.EnvironmentID, a.ProjectID, a.ConversationID, a.ExecutionID, a.ToolName, a.Title,
		a.Kind, a.Format, a.Sensitivity, a.ContentType, a.State, a.StoragePath, a.Encryption, a.CreatedAt, a.UpdatedAt)
	return err
}

// UpdateEnvironmentArtifactCounters records received and durable byte counts.
// received is every byte accepted from the producer; durable is every byte
// fsynced (sealed chunks plus the synced prefix of the open chunk). Best
// effort: recovery always trusts the bytes on disk, never these counters.
func (db *DB) UpdateEnvironmentArtifactCounters(id string, received, durable int64) error {
	_, err := db.Exec(`UPDATE environment_artifacts SET received_bytes=?, durable_bytes=?, updated_at=? WHERE id=?`,
		received, durable, time.Now().UTC(), id)
	return err
}

// UpdateEnvironmentArtifactProgress is kept for callers that only track bytes
// written; it records the same value in both counters.
func (db *DB) UpdateEnvironmentArtifactProgress(id string, bytes int64) error {
	return db.UpdateEnvironmentArtifactCounters(id, bytes, bytes)
}

// FinishEnvironmentArtifact finalizes a stream. storagePath is the content-addressed
// object path (relative to the artifact root); empty when no bytes were stored.
func (db *DB) FinishEnvironmentArtifact(id, sha, storagePath, kind, format, sensitivity, contentType, state, note string, size int64, truncated bool) error {
	now := time.Now().UTC()
	if state == "" {
		state = EnvironmentArtifactComplete
	}
	if format == "" {
		format = "unknown"
	}
	if sensitivity == "" {
		sensitivity = EnvironmentArtifactSensitivityInternal
	}
	_, err := db.Exec(`UPDATE environment_artifacts SET
		sha256=?, storage_path=?, kind=?, format=?, sensitivity=?, content_type=?, state=?, error=?, size_bytes=?, received_bytes=?, durable_bytes=?, bytes_written=?, truncated=?, updated_at=?, completed_at=?
		WHERE id=? AND state=?`,
		sha, storagePath, kind, format, sensitivity, contentType, state, note, size, size, size, size, boolInt(truncated), now, now, id, EnvironmentArtifactStreaming)
	return err
}

// StageEnvironmentArtifactObject records the intended object path and hash while
// the row is still streaming. If the process dies after the rename but before the
// final update, recovery can link the object instead of reporting it missing.
func (db *DB) StageEnvironmentArtifactObject(id, sha, objectPath string, size int64) error {
	_, err := db.Exec(`UPDATE environment_artifacts SET sha256=?, object_path=?, size_bytes=?, updated_at=? WHERE id=? AND state=?`,
		sha, objectPath, size, time.Now().UTC(), id, EnvironmentArtifactStreaming)
	return err
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

const environmentArtifactColumns = `id, environment_id, COALESCE(project_id,''), COALESCE(conversation_id,''), COALESCE(execution_id,''),
	COALESCE(tool_name,''), COALESCE(title,''), kind, COALESCE(format,''), COALESCE(sensitivity,'internal'), content_type, state, COALESCE(storage_path,''), COALESCE(object_path,''), COALESCE(sha256,''), COALESCE(encryption,''),
	size_bytes, COALESCE(received_bytes,0), COALESCE(durable_bytes,0), bytes_written, COALESCE(truncated,0), COALESCE(error,''), created_at, updated_at, completed_at`

func scanEnvironmentArtifact(r rowScanner) (*EnvironmentArtifact, error) {
	var a EnvironmentArtifact
	var truncated int
	var completed sql.NullTime
	err := r.Scan(&a.ID, &a.EnvironmentID, &a.ProjectID, &a.ConversationID, &a.ExecutionID,
		&a.ToolName, &a.Title, &a.Kind, &a.Format, &a.Sensitivity, &a.ContentType, &a.State, &a.StoragePath, &a.ObjectPath, &a.SHA256, &a.Encryption,
		&a.SizeBytes, &a.ReceivedBytes, &a.DurableBytes, &a.BytesWritten, &truncated, &a.Error, &a.CreatedAt, &a.UpdatedAt, &completed)
	a.Truncated = truncated != 0
	if completed.Valid {
		t := completed.Time
		a.CompletedAt = &t
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// GetEnvironmentArtifact returns one artifact scoped to the environment.
func (db *DB) GetEnvironmentArtifact(environmentID, id string) (*EnvironmentArtifact, error) {
	row := db.QueryRow(`SELECT `+environmentArtifactColumns+` FROM environment_artifacts WHERE environment_id=? AND id=?`, environmentID, id)
	a, err := scanEnvironmentArtifact(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnvironmentArtifactNotFound
	}
	return a, err
}

// ListEnvironmentArtifacts returns environment artifacts, optionally filtered by
// project. ordering is newest first.
func (db *DB) ListEnvironmentArtifacts(environmentID, projectID string, limit int) ([]*EnvironmentArtifact, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT ` + environmentArtifactColumns + ` FROM environment_artifacts WHERE environment_id=?`
	args := []interface{}{environmentID}
	if strings.TrimSpace(projectID) != "" {
		query += ` AND project_id=?`
		args = append(args, strings.TrimSpace(projectID))
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*EnvironmentArtifact, 0, limit)
	for rows.Next() {
		a, err := scanEnvironmentArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListProjectArtifacts returns artifacts stamped with the project across every
// environment linked to it.
func (db *DB) ListProjectArtifacts(projectID string, limit int) ([]*EnvironmentArtifact, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := db.Query(`SELECT `+environmentArtifactColumns+` FROM environment_artifacts
		WHERE project_id=? ORDER BY created_at DESC LIMIT ?`, strings.TrimSpace(projectID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*EnvironmentArtifact, 0, limit)
	for rows.Next() {
		a, err := scanEnvironmentArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CountProjectArtifacts counts artifacts stamped with the project.
func (db *DB) CountProjectArtifacts(projectID string) (int, error) {
	var count int
	err := db.QueryRow(`SELECT COUNT(*) FROM environment_artifacts WHERE project_id=?`, strings.TrimSpace(projectID)).Scan(&count)
	return count, err
}

// HasEnvironmentArtifactForExecution reports whether a completed, readable
// environment artifact exists for the given tool execution. The environment is
// the durable home of tool output; a finding that cites such an execution has
// real tool evidence even when no evidence-row import has happened yet.
func (db *DB) HasEnvironmentArtifactForExecution(toolExecutionID string) (bool, error) {
	toolExecutionID = strings.TrimSpace(toolExecutionID)
	if toolExecutionID == "" {
		return false, nil
	}
	var count int
	err := db.QueryRow(`SELECT COUNT(*) FROM environment_artifacts
		WHERE execution_id = ? AND state = ?
		  AND (COALESCE(object_path,'') <> '' OR COALESCE(storage_path,'') <> '')`,
		toolExecutionID, EnvironmentArtifactComplete).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// ListStreamingEnvironmentArtifacts returns rows a restart must reconcile with
// the part files on disk.
func (db *DB) ListStreamingEnvironmentArtifacts() ([]*EnvironmentArtifact, error) {
	rows, err := db.Query(`SELECT `+environmentArtifactColumns+` FROM environment_artifacts WHERE state=? ORDER BY created_at`, EnvironmentArtifactStreaming)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EnvironmentArtifact
	for rows.Next() {
		a, err := scanEnvironmentArtifact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// MarkEnvironmentArtifactState is used by recovery when the part file is gone or
// cannot be finalized.
func (db *DB) MarkEnvironmentArtifactState(id, state, note string) error {
	now := time.Now().UTC()
	_, err := db.Exec(`UPDATE environment_artifacts SET state=?, error=?, updated_at=? WHERE id=? AND state=?`, state, note, now, id, EnvironmentArtifactStreaming)
	return err
}

// GetEnvironmentArtifactByID returns an artifact without an environment scope.
// Callers that serve data must still authorize against the row's EnvironmentID.
func (db *DB) GetEnvironmentArtifactByID(id string) (*EnvironmentArtifact, error) {
	row := db.QueryRow(`SELECT `+environmentArtifactColumns+` FROM environment_artifacts WHERE id=?`, id)
	a, err := scanEnvironmentArtifact(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnvironmentArtifactNotFound
	}
	return a, err
}

// AppendEnvironmentArtifactChunk records a sealed chunk and advances the durable
// byte counter in one transaction. Chunks are written only after fsync.
func (db *DB) AppendEnvironmentArtifactChunk(c *EnvironmentArtifactChunk) error {
	if c == nil || strings.TrimSpace(c.ArtifactID) == "" {
		return errors.New("artifact chunk requires an artifact_id")
	}
	if c.ID == "" {
		c.ID = "chunk-" + c.ArtifactID + "-" + time.Now().UTC().Format("20060102150405.000000000")
	}
	if c.DurableAt.IsZero() {
		c.DurableAt = time.Now().UTC()
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO environment_artifact_chunks
		(id, artifact_id, sequence, offset, size_bytes, sha256, storage_key, durable_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.ArtifactID, c.Sequence, c.Offset, c.SizeBytes, c.SHA256, c.StorageKey, c.DurableAt); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE environment_artifacts SET durable_bytes=durable_bytes+?, updated_at=? WHERE id=?`,
		c.SizeBytes, time.Now().UTC(), c.ArtifactID); err != nil {
		return err
	}
	return tx.Commit()
}

// ListEnvironmentArtifactChunks returns sealed chunks ordered by sequence.
func (db *DB) ListEnvironmentArtifactChunks(artifactID string) ([]*EnvironmentArtifactChunk, error) {
	rows, err := db.Query(`SELECT id, artifact_id, sequence, offset, size_bytes, sha256, storage_key, durable_at, consolidated_at
		FROM environment_artifact_chunks WHERE artifact_id=? ORDER BY sequence`, artifactID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EnvironmentArtifactChunk
	for rows.Next() {
		var c EnvironmentArtifactChunk
		var consolidated sql.NullTime
		if err := rows.Scan(&c.ID, &c.ArtifactID, &c.Sequence, &c.Offset, &c.SizeBytes, &c.SHA256, &c.StorageKey, &c.DurableAt, &consolidated); err != nil {
			return nil, err
		}
		if consolidated.Valid {
			t := consolidated.Time
			c.ConsolidatedAt = &t
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// MarkEnvironmentArtifactChunksConsolidated records that chunk bytes were folded
// into the content-addressed object.
func (db *DB) MarkEnvironmentArtifactChunksConsolidated(artifactID string) error {
	_, err := db.Exec(`UPDATE environment_artifact_chunks SET consolidated_at=? WHERE artifact_id=? AND consolidated_at IS NULL`,
		time.Now().UTC(), artifactID)
	return err
}

// EnqueueEnvironmentArtifactProcessing schedules one parser run. Idempotent per
// (artifact, processor, version): re-enqueueing does not duplicate work.
func (db *DB) EnqueueEnvironmentArtifactProcessing(artifactID, environmentID, processor, version string) error {
	_, err := db.Exec(`INSERT OR IGNORE INTO environment_artifact_processing
		(id, artifact_id, environment_id, processor, processor_version, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"proc-"+artifactID+"-"+processor+"-"+version, artifactID, environmentID, processor, version,
		EnvironmentArtifactProcessingPending, time.Now().UTC())
	return err
}

// ClaimPendingEnvironmentArtifactProcessing moves up to limit pending rows to
// running and returns them. The conditional UPDATE makes two workers safe.
func (db *DB) ClaimPendingEnvironmentArtifactProcessing(limit int) ([]*EnvironmentArtifactProcessing, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := db.Query(`SELECT id FROM environment_artifact_processing WHERE status=? ORDER BY created_at LIMIT ?`,
		EnvironmentArtifactProcessingPending, limit)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	var claimed []*EnvironmentArtifactProcessing
	for _, id := range ids {
		res, err := db.Exec(`UPDATE environment_artifact_processing SET status=?, attempt=attempt+1, started_at=? WHERE id=? AND status=?`,
			EnvironmentArtifactProcessingRunning, now, id, EnvironmentArtifactProcessingPending)
		if err != nil {
			return claimed, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		p, err := db.getEnvironmentArtifactProcessing(id)
		if err != nil {
			return claimed, err
		}
		claimed = append(claimed, p)
	}
	return claimed, nil
}

func (db *DB) getEnvironmentArtifactProcessing(id string) (*EnvironmentArtifactProcessing, error) {
	var p EnvironmentArtifactProcessing
	var started, completed sql.NullTime
	err := db.QueryRow(`SELECT id, artifact_id, environment_id, processor, processor_version, status, attempt, COALESCE(result,''), COALESCE(error,''), created_at, started_at, completed_at
		FROM environment_artifact_processing WHERE id=?`, id).
		Scan(&p.ID, &p.ArtifactID, &p.EnvironmentID, &p.Processor, &p.ProcessorVersion, &p.Status, &p.Attempt, &p.Result, &p.Error, &p.CreatedAt, &started, &completed)
	if err != nil {
		return nil, err
	}
	if started.Valid {
		t := started.Time
		p.StartedAt = &t
	}
	if completed.Valid {
		t := completed.Time
		p.CompletedAt = &t
	}
	return &p, nil
}

// FinishEnvironmentArtifactProcessing records the parser outcome. It never
// touches the artifact row.
func (db *DB) FinishEnvironmentArtifactProcessing(id, status, result, note string) error {
	now := time.Now().UTC()
	_, err := db.Exec(`UPDATE environment_artifact_processing SET status=?, result=?, error=?, completed_at=? WHERE id=?`,
		status, result, note, now, id)
	return err
}

// ListEnvironmentArtifactProcessing returns the processing runs for one artifact.
func (db *DB) ListEnvironmentArtifactProcessing(artifactID string) ([]*EnvironmentArtifactProcessing, error) {
	rows, err := db.Query(`SELECT id, artifact_id, environment_id, processor, processor_version, status, attempt, COALESCE(result,''), COALESCE(error,''), created_at, started_at, completed_at
		FROM environment_artifact_processing WHERE artifact_id=? ORDER BY created_at`, artifactID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EnvironmentArtifactProcessing
	for rows.Next() {
		var p EnvironmentArtifactProcessing
		var started, completed sql.NullTime
		if err := rows.Scan(&p.ID, &p.ArtifactID, &p.EnvironmentID, &p.Processor, &p.ProcessorVersion, &p.Status, &p.Attempt, &p.Result, &p.Error, &p.CreatedAt, &started, &completed); err != nil {
			return nil, err
		}
		if started.Valid {
			t := started.Time
			p.StartedAt = &t
		}
		if completed.Valid {
			t := completed.Time
			p.CompletedAt = &t
		}
		out = append(out, &p)
	}
	return out, rows.Err()
}

// ResetRunningEnvironmentArtifactProcessing returns interrupted parser runs to
// pending so a restart retries them instead of leaving them stuck.
func (db *DB) ResetRunningEnvironmentArtifactProcessing() (int, error) {
	res, err := db.Exec(`UPDATE environment_artifact_processing SET status=? WHERE status=?`,
		EnvironmentArtifactProcessingPending, EnvironmentArtifactProcessingRunning)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// LinkEnvironmentArtifacts records a derived relationship such as
// archive → extracted file or dump → parsed table.
func (db *DB) LinkEnvironmentArtifacts(artifactID, relatedArtifactID, relation string) error {
	_, err := db.Exec(`INSERT OR IGNORE INTO environment_artifact_relationships (id, artifact_id, related_artifact_id, relation, created_at)
		VALUES (?, ?, ?, ?, ?)`, "rel-"+artifactID+"-"+relatedArtifactID+"-"+relation, artifactID, relatedArtifactID, relation, time.Now().UTC())
	return err
}

// ListRelatedEnvironmentArtifacts returns artifacts linked to the given one.
func (db *DB) ListRelatedEnvironmentArtifacts(artifactID string) ([]map[string]string, error) {
	rows, err := db.Query(`SELECT related_artifact_id, relation FROM environment_artifact_relationships WHERE artifact_id=? ORDER BY created_at`, artifactID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]string
	for rows.Next() {
		var related, relation string
		if err := rows.Scan(&related, &relation); err != nil {
			return nil, err
		}
		out = append(out, map[string]string{"artifact_id": related, "relation": relation})
	}
	return out, rows.Err()
}

// SetEnvironmentArtifactRetention assigns a retention class; a hold prevents
// expiry-based deletion.
func (db *DB) SetEnvironmentArtifactRetention(artifactID, retentionClass string, expiresAt *time.Time, hold bool) error {
	_, err := db.Exec(`INSERT INTO environment_artifact_retention (artifact_id, retention_class, expires_at, hold, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(artifact_id) DO UPDATE SET retention_class=excluded.retention_class, expires_at=excluded.expires_at, hold=excluded.hold, updated_at=excluded.updated_at`,
		artifactID, retentionClass, expiresAt, boolInt(hold), time.Now().UTC())
	return err
}

// EnvironmentArtifactRetention describes the retention policy for an artifact.
type EnvironmentArtifactRetention struct {
	ArtifactID     string     `json:"artifact_id"`
	RetentionClass string     `json:"retention_class"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	Hold           bool       `json:"hold"`
	DeletedAt      *time.Time `json:"deleted_at,omitempty"`
}

// GetEnvironmentArtifactRetention returns the retention policy, or nil when none is set.
func (db *DB) GetEnvironmentArtifactRetention(artifactID string) (*EnvironmentArtifactRetention, error) {
	var r EnvironmentArtifactRetention
	var expires, deleted sql.NullTime
	var hold int
	err := db.QueryRow(`SELECT artifact_id, retention_class, expires_at, hold, deleted_at FROM environment_artifact_retention WHERE artifact_id=?`, artifactID).
		Scan(&r.ArtifactID, &r.RetentionClass, &expires, &hold, &deleted)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Hold = hold != 0
	if expires.Valid {
		t := expires.Time
		r.ExpiresAt = &t
	}
	if deleted.Valid {
		t := deleted.Time
		r.DeletedAt = &t
	}
	return &r, nil
}
