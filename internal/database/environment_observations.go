package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Artifact-derived observations are what the Environment learned from captured
// material, separate from the artifact bytes. They are structural, provenance-
// linked and epistemic: a parser can OBSERVE a column; it cannot VALIDATE that
// the application uses it.

const (
	ObservationStructure     = "STRUCTURE"
	ObservationConfiguration = "CONFIGURATION"
	ObservationAsset         = "ASSET"
	ObservationSecurity      = "SECURITY_OBSERVATION"
	ObservationRelationship  = "RELATIONSHIP"

	EpistemicObserved   = "OBSERVED"
	EpistemicInferred   = "INFERRED"
	EpistemicHypothesis = "HYPOTHESIS"
	EpistemicValidated  = "VALIDATED"
	EpistemicRefuted    = "REFUTED"
	EpistemicStale      = "STALE"

	ObservationStatusActive     = "active"
	ObservationStatusSuperseded = "superseded"
	ObservationStatusRetracted  = "retracted"
)

var observationTypes = map[string]bool{
	ObservationStructure: true, ObservationConfiguration: true, ObservationAsset: true,
	ObservationSecurity: true, ObservationRelationship: true,
}

var epistemicStates = map[string]bool{
	EpistemicObserved: true, EpistemicInferred: true, EpistemicHypothesis: true,
	EpistemicValidated: true, EpistemicRefuted: true, EpistemicStale: true,
}

// EnvironmentObservation is one durable fact extracted from an artifact. It
// never contains the raw record value: a password-hash column is OBSERVED, the
// hashes themselves stay in artifact storage.
type EnvironmentObservation struct {
	ID             string     `json:"id"`
	ArtifactID     string     `json:"artifact_id"`
	EnvironmentID  string     `json:"environment_id"`
	ExecutionID    string     `json:"execution_id,omitempty"`
	Type           string     `json:"observation_type"`
	Subject        string     `json:"subject"`
	Predicate      string     `json:"predicate"`
	Object         string     `json:"object,omitempty"`
	Confidence     float64    `json:"confidence"`
	EpistemicState string     `json:"epistemic_state"`
	Status         string     `json:"status"`
	Parser         string     `json:"parser"`
	ParserVersion  string     `json:"parser_version"`
	SourceLocation string     `json:"source_location,omitempty"`
	SourceRecord   string     `json:"source_record_ref,omitempty"`
	Sensitivity    string     `json:"sensitivity"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	SupersededAt   *time.Time `json:"superseded_at,omitempty"`
	SupersedesID   string     `json:"supersedes_id,omitempty"`
}

// NewEnvironmentObservation is an unvalidated parser candidate. The database
// validates and normalizes it inside InsertArtifactObservations.
type NewEnvironmentObservation struct {
	Type           string
	Subject        string
	Predicate      string
	Object         string
	Confidence     float64
	EpistemicState string
	SourceLocation string
	SourceRecord   string
	Sensitivity    string
}

// ObservationFilter narrows an observation listing.
type ObservationFilter struct {
	ArtifactID       string
	Type             string
	Status           string
	EpistemicState   string
	Query            string
	Limit            int
	IncludeClosed    bool
	ExcludeSensitive bool
	ExcludeInferred  bool
}

func (db *DB) initEnvironmentObservations() error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS environment_artifact_observations (
		id TEXT PRIMARY KEY,
		artifact_id TEXT NOT NULL,
		environment_id TEXT NOT NULL,
		execution_id TEXT NOT NULL DEFAULT '',
		observation_type TEXT NOT NULL,
		subject TEXT NOT NULL,
		predicate TEXT NOT NULL,
		object TEXT NOT NULL DEFAULT '',
		confidence REAL NOT NULL DEFAULT 0.5,
		epistemic_state TEXT NOT NULL DEFAULT 'OBSERVED',
		status TEXT NOT NULL DEFAULT 'active',
		parser TEXT NOT NULL,
		parser_version TEXT NOT NULL,
		source_location TEXT NOT NULL DEFAULT '',
		source_record_ref TEXT NOT NULL DEFAULT '',
		sensitivity TEXT NOT NULL DEFAULT 'internal',
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL,
		superseded_at DATETIME,
		supersedes_id TEXT NOT NULL DEFAULT '',
		UNIQUE(artifact_id, parser, parser_version, observation_type, subject, predicate, object))`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_observations_env ON environment_artifact_observations(environment_id, observation_type, status, created_at)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_observations_artifact ON environment_artifact_observations(artifact_id, parser_version)`); err != nil {
		return err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_environment_observations_subject ON environment_artifact_observations(environment_id, subject)`); err != nil {
		return err
	}
	return nil
}

func sanitizeObservationField(name, v string, max int) string {
	v = strings.TrimSpace(v)
	v = strings.ReplaceAll(v, "\x00", "")
	if len([]rune(v)) > max {
		r := []rune(v)
		v = string(r[:max])
	}
	return v
}

// normalizeObservation validates one parser candidate. It is deterministic and
// performs no interpretation of the content: text stays data.
func normalizeObservation(o NewEnvironmentObservation) (NewEnvironmentObservation, error) {
	o.Type = strings.ToUpper(sanitizeObservationField("type", o.Type, 32))
	if !observationTypes[o.Type] {
		return o, fmt.Errorf("unknown observation type %q", o.Type)
	}
	o.Subject = sanitizeObservationField("subject", o.Subject, 512)
	o.Predicate = sanitizeObservationField("predicate", o.Predicate, 128)
	o.Object = sanitizeObservationField("object", o.Object, 512)
	if o.Subject == "" || o.Predicate == "" {
		return o, errors.New("observation subject and predicate are required")
	}
	if o.Confidence < 0 {
		o.Confidence = 0
	}
	if o.Confidence > 1 {
		o.Confidence = 1
	}
	if o.Confidence == 0 {
		o.Confidence = 0.5
	}
	o.EpistemicState = strings.ToUpper(sanitizeObservationField("state", o.EpistemicState, 24))
	if o.EpistemicState == "" {
		o.EpistemicState = EpistemicObserved
	}
	if !epistemicStates[o.EpistemicState] {
		return o, fmt.Errorf("unknown epistemic state %q", o.EpistemicState)
	}
	o.SourceRecord = sanitizeObservationField("source_record", o.SourceRecord, 512)
	o.Sensitivity = strings.ToLower(sanitizeObservationField("sensitivity", o.Sensitivity, 24))
	switch o.Sensitivity {
	case EnvironmentArtifactSensitivityPublic, EnvironmentArtifactSensitivityInternal,
		EnvironmentArtifactSensitivitySensitive, EnvironmentArtifactSensitivitySecret,
		EnvironmentArtifactSensitivityRestricted:
	case "":
	default:
		o.Sensitivity = EnvironmentArtifactSensitivityInternal
	}
	if strings.TrimSpace(o.SourceLocation) != "" {
		if !json.Valid([]byte(o.SourceLocation)) {
			return o, errors.New("source_location must be JSON")
		}
	}
	return o, nil
}

// InsertArtifactObservations records validated parser candidates for one artifact
// and parser version. Idempotent: the UNIQUE key means processing the same bytes
// with the same parser twice inserts nothing additional. It verifies that the
// artifact actually belongs to the environment before accepting anything.
func (db *DB) InsertArtifactObservations(environmentID, artifactID, executionID, parser, parserVersion string, candidates []NewEnvironmentObservation) (int, error) {
	environmentID = strings.TrimSpace(environmentID)
	artifactID = strings.TrimSpace(artifactID)
	parser = sanitizeObservationField("parser", parser, 64)
	parserVersion = sanitizeObservationField("version", parserVersion, 32)
	if environmentID == "" || artifactID == "" || parser == "" || parserVersion == "" {
		return 0, errors.New("environment, artifact, parser and parser version are required")
	}
	artifact, err := db.GetEnvironmentArtifactByID(artifactID)
	if err != nil {
		return 0, err
	}
	if artifact.EnvironmentID != environmentID {
		return 0, fmt.Errorf("artifact %s belongs to another environment", artifactID)
	}
	if strings.TrimSpace(executionID) == "" {
		executionID = artifact.ExecutionID
	}
	if len(candidates) == 0 {
		return 0, nil
	}
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC()
	inserted := 0
	for _, raw := range candidates {
		o, nerr := normalizeObservation(raw)
		if nerr != nil {
			continue
		}
		sensitivity := o.Sensitivity
		if sensitivity == "" {
			sensitivity = artifact.Sensitivity
		}
		if sensitivity == "" {
			sensitivity = EnvironmentArtifactSensitivityInternal
		}
		res, ierr := tx.Exec(`INSERT OR IGNORE INTO environment_artifact_observations
			(id, artifact_id, environment_id, execution_id, observation_type, subject, predicate, object, confidence,
			 epistemic_state, status, parser, parser_version, source_location, source_record_ref, sensitivity, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			uuid.NewString(), artifactID, environmentID, executionID, o.Type, o.Subject, o.Predicate, o.Object, o.Confidence,
			o.EpistemicState, ObservationStatusActive, parser, parserVersion, o.SourceLocation, o.SourceRecord, sensitivity, now, now)
		if ierr != nil {
			return inserted, ierr
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted++
		}
	}
	if err := tx.Commit(); err != nil {
		return inserted, err
	}
	return inserted, nil
}

// SupersedeArtifactObservations keeps older parser-version observations as
// history: they become superseded/STALE instead of being overwritten by the new
// version. Observations from the current version are untouched.
func (db *DB) SupersedeArtifactObservations(artifactID, parser, currentVersion string) (int, error) {
	now := time.Now().UTC()
	res, err := db.Exec(`UPDATE environment_artifact_observations
		SET status=?, epistemic_state=?, superseded_at=?, updated_at=?
		WHERE artifact_id=? AND parser=? AND parser_version<>? AND status=?`,
		ObservationStatusSuperseded, EpistemicStale, now, now, strings.TrimSpace(artifactID), strings.TrimSpace(parser), strings.TrimSpace(currentVersion), ObservationStatusActive)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

const observationColumns = `id, artifact_id, environment_id, COALESCE(execution_id,''), observation_type, subject, predicate, COALESCE(object,''),
	confidence, epistemic_state, status, parser, parser_version, COALESCE(source_location,''), COALESCE(source_record_ref,''),
	sensitivity, created_at, updated_at, superseded_at, COALESCE(supersedes_id,'')`

func scanObservation(r rowScanner) (*EnvironmentObservation, error) {
	var o EnvironmentObservation
	var superseded sql.NullTime
	err := r.Scan(&o.ID, &o.ArtifactID, &o.EnvironmentID, &o.ExecutionID, &o.Type, &o.Subject, &o.Predicate, &o.Object,
		&o.Confidence, &o.EpistemicState, &o.Status, &o.Parser, &o.ParserVersion, &o.SourceLocation, &o.SourceRecord,
		&o.Sensitivity, &o.CreatedAt, &o.UpdatedAt, &superseded, &o.SupersedesID)
	if superseded.Valid {
		t := superseded.Time
		o.SupersededAt = &t
	}
	if err != nil {
		return nil, err
	}
	return &o, nil
}

// ListEnvironmentObservations returns observations owned by the environment.
func (db *DB) ListEnvironmentObservations(environmentID string, f ObservationFilter) ([]*EnvironmentObservation, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT ` + observationColumns + ` FROM environment_artifact_observations WHERE environment_id=?`
	args := []interface{}{strings.TrimSpace(environmentID)}
	if v := strings.TrimSpace(f.ArtifactID); v != "" {
		query += ` AND artifact_id=?`
		args = append(args, v)
	}
	if v := strings.ToUpper(strings.TrimSpace(f.Type)); v != "" {
		query += ` AND observation_type=?`
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.EpistemicState); v != "" {
		query += ` AND epistemic_state=?`
		args = append(args, strings.ToUpper(v))
	}
	switch {
	case strings.TrimSpace(f.Status) != "":
		query += ` AND status=?`
		args = append(args, strings.TrimSpace(f.Status))
	case !f.IncludeClosed:
		query += ` AND status=?`
		args = append(args, ObservationStatusActive)
	}
	if f.ExcludeSensitive {
		query += ` AND sensitivity NOT IN (?, ?)`
		args = append(args, EnvironmentArtifactSensitivitySecret, EnvironmentArtifactSensitivityRestricted)
	}
	if f.ExcludeInferred {
		query += ` AND epistemic_state<>?`
		args = append(args, EpistemicInferred)
	}
	if v := strings.TrimSpace(f.Query); v != "" {
		like := "%" + strings.ToLower(v) + "%"
		query += ` AND (lower(subject) LIKE ? OR lower(predicate) LIKE ? OR lower(object) LIKE ?)`
		args = append(args, like, like, like)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*EnvironmentObservation
	for rows.Next() {
		o, err := scanObservation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// GetEnvironmentObservation returns one observation scoped to the environment.
func (db *DB) GetEnvironmentObservation(environmentID, id string) (*EnvironmentObservation, error) {
	row := db.QueryRow(`SELECT `+observationColumns+` FROM environment_artifact_observations WHERE environment_id=? AND id=?`, strings.TrimSpace(environmentID), id)
	o, err := scanObservation(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnvironmentArtifactNotFound
	}
	return o, err
}

// CountEnvironmentObservations returns counts by type for an environment,
// counting only active observations unless includeClosed is set.
func (db *DB) CountEnvironmentObservations(environmentID string, includeClosed, includeSensitive bool) (map[string]int, error) {
	query := `SELECT observation_type, COUNT(*) FROM environment_artifact_observations WHERE environment_id=?`
	if !includeClosed {
		query += ` AND status='` + ObservationStatusActive + `'`
	}
	query += ` GROUP BY observation_type`
	rows, err := db.Query(query, strings.TrimSpace(environmentID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var t string
		var n int
		if err := rows.Scan(&t, &n); err != nil {
			return nil, err
		}
		out[t] = n
	}
	return out, rows.Err()
}

// LatestObservationParserVersion returns the highest recorded parser version for
// an artifact and parser, so a run only supersedes older versions.
func (db *DB) LatestObservationParserVersion(artifactID, parser string) (string, error) {
	rows, err := db.Query(`SELECT DISTINCT parser_version FROM environment_artifact_observations WHERE artifact_id=? AND parser=?`, strings.TrimSpace(artifactID), strings.TrimSpace(parser))
	if err != nil {
		return "", err
	}
	defer rows.Close()
	latest := ""
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return "", err
		}
		if versionAtLeast(v, latest) {
			latest = v
		}
	}
	return latest, rows.Err()
}

func versionAtLeast(a, b string) bool {
	b = strings.TrimSpace(b)
	if b == "" {
		return true
	}
	ai, aerr := strconv.Atoi(strings.TrimSpace(a))
	bi, berr := strconv.Atoi(b)
	if aerr == nil && berr == nil {
		return ai >= bi
	}
	return strings.TrimSpace(a) >= b
}

// RequeueEnvironmentArtifactProcessing reopens one parser run so an operator can
// reprocess an artifact with the current parser. It never touches the artifact.
func (db *DB) RequeueEnvironmentArtifactProcessing(artifactID, environmentID, processor, version string) error {
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO environment_artifact_processing
		(id, artifact_id, environment_id, processor, processor_version, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(artifact_id, processor, processor_version) DO UPDATE SET
			status=excluded.status, result='', error='', started_at=NULL, completed_at=NULL`,
		"proc-"+artifactID+"-"+processor+"-"+version, artifactID, environmentID, processor, version,
		EnvironmentArtifactProcessingPending, now)
	return err
}

// ValidObservationType reports whether the type is one of the contract values.
func ValidObservationType(t string) bool {
	return observationTypes[strings.ToUpper(strings.TrimSpace(t))]
}
