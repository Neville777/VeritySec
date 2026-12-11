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

var (
	// ErrCapabilityNotFound is returned when no capability row exists.
	ErrCapabilityNotFound = errors.New("environment capability not found")
	// ErrCapabilityTransition is returned when a lifecycle transition is not
	// valid from the current state.
	ErrCapabilityTransition = errors.New("capability transition not allowed")
)

// CapabilityStateExecutable reports whether a lifecycle state may execute.
// Only approved or active capabilities run; discovery, installation and
// validation are necessary but not sufficient.
func CapabilityStateExecutable(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case CapabilityStateApproved, CapabilityStateActive:
		return true
	}
	return false
}

func capabilityGateForState(state string) (status, trust string) {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case CapabilityStateApproved, CapabilityStateActive:
		return EnvironmentCapabilityAvailable, EnvironmentCapabilityTrusted
	case CapabilityStateQuarantined:
		return EnvironmentCapabilityQuarantined, EnvironmentCapabilityUnverified
	case CapabilityStateUnverified, CapabilityStateVerified:
		return EnvironmentCapabilityAvailable, EnvironmentCapabilityUnverified
	default:
		return EnvironmentCapabilityDisabled, EnvironmentCapabilityUnverified
	}
}

func capabilityStateAllowed(state string, from []string) bool {
	if len(from) == 0 {
		return true
	}
	for _, candidate := range from {
		if candidate == state {
			return true
		}
	}
	return false
}

// capabilityTransition writes one lifecycle revision atomically: current row,
// immutable history snapshot and audit event. Callers pass the fully built next
// snapshot; identity, revision and timestamps are owned here.
func (db *DB) capabilityTransition(environmentID, toolName string, allowedFrom []string, next *EnvironmentCapability, eventType string) (*EnvironmentCapability, error) {
	environmentID = strings.TrimSpace(environmentID)
	toolName = strings.TrimSpace(toolName)
	if environmentID == "" || toolName == "" {
		return nil, errors.New("environment_id and tool_name are required")
	}
	if next == nil || strings.TrimSpace(next.State) == "" {
		return nil, errors.New("target state is required")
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

	var revision int
	current, err := scanEnvironmentCapability(tx.QueryRow(`SELECT `+environmentCapabilityCols+
		` FROM environment_capabilities WHERE environment_id=? AND tool_name=?`, environmentID, toolName))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if !capabilityStateAllowed("", allowedFrom) {
			return nil, fmt.Errorf("%w: no capability %s", ErrCapabilityNotFound, toolName)
		}
		revision = 1
		next.EnvironmentID = environmentID
		next.ToolName = toolName
		status, trust := capabilityGateForState(next.State)
		next.Status, next.Trust = status, trust
		next.Version = revision
		next.UpdatedAt = now
		deps := mustMarshalString(next.Dependencies)
		if _, err := tx.Exec(`INSERT INTO environment_capabilities
			(environment_id, tool_name, state, status, trust, note, source, implementation, implementation_version,
			 manifest_hash, dependencies, validation_result, validation_detail, validated_by, validated_at,
			 installed_by, installed_at, approved_by, approved_at, activated_by, activated_at,
			 quarantined_from, replaced_by, reason, version, updated_by, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			environmentID, toolName, next.State, status, trust, next.Note, next.Source, next.Implementation,
			next.ImplementationVersion, next.ManifestHash, deps, next.ValidationResult, next.ValidationDetail,
			next.ValidatedBy, formatSQLiteUTC(next.ValidatedAt), next.InstalledBy, formatSQLiteUTC(next.InstalledAt),
			next.ApprovedBy, formatSQLiteUTC(next.ApprovedAt), next.ActivatedBy, formatSQLiteUTC(next.ActivatedAt),
			next.QuarantinedFrom, next.ReplacedBy, next.Reason, revision, next.UpdatedBy, now); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		if !capabilityStateAllowed(current.State, allowedFrom) {
			return nil, fmt.Errorf("%w: capability %s is %s", ErrCapabilityTransition, toolName, current.State)
		}
		revision = current.Version + 1
		next.EnvironmentID = environmentID
		next.ToolName = toolName
		status, trust := capabilityGateForState(next.State)
		next.Status, next.Trust = status, trust
		next.Version = revision
		next.UpdatedAt = now
		if _, err := tx.Exec(`UPDATE environment_capabilities SET
			state=?, status=?, trust=?, note=?, source=?, implementation=?, implementation_version=?,
			manifest_hash=?, dependencies=?, validation_result=?, validation_detail=?, validated_by=?, validated_at=?,
			installed_by=?, installed_at=?, approved_by=?, approved_at=?, activated_by=?, activated_at=?,
			quarantined_from=?, replaced_by=?, reason=?, version=?, updated_by=?, updated_at=?
			WHERE environment_id=? AND tool_name=?`,
			next.State, status, trust, next.Note, next.Source, next.Implementation,
			next.ImplementationVersion, next.ManifestHash, mustMarshalString(next.Dependencies),
			next.ValidationResult, next.ValidationDetail, next.ValidatedBy, formatSQLiteUTC(next.ValidatedAt),
			next.InstalledBy, formatSQLiteUTC(next.InstalledAt), next.ApprovedBy, formatSQLiteUTC(next.ApprovedAt),
			next.ActivatedBy, formatSQLiteUTC(next.ActivatedAt), next.QuarantinedFrom, next.ReplacedBy,
			next.Reason, revision, next.UpdatedBy, now, environmentID, toolName); err != nil {
			return nil, err
		}
	}

	if _, err := tx.Exec(`INSERT INTO environment_capability_versions
		(id, environment_id, tool_name, revision, state, source, implementation, implementation_version,
		 manifest_hash, dependencies, validation_result, validation_detail, note, actor, reason, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		uuid.NewString(), environmentID, toolName, revision, next.State, next.Source, next.Implementation,
		next.ImplementationVersion, next.ManifestHash, mustMarshalString(next.Dependencies),
		next.ValidationResult, next.ValidationDetail, next.Note, next.UpdatedBy, next.Reason, now); err != nil {
		return nil, err
	}
	detail, _ := json.Marshal(map[string]interface{}{
		"state": next.State, "revision": revision, "reason": next.Reason,
		"implementation_version": next.ImplementationVersion, "manifest_hash": next.ManifestHash,
	})
	if err := db.insertEnvironmentAudit(tx, environmentID, next.UpdatedBy, eventType, toolName, string(detail), now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return next, nil
}

func cloneCapability(current *EnvironmentCapability) *EnvironmentCapability {
	if current == nil {
		return &EnvironmentCapability{}
	}
	next := *current
	next.Dependencies = append([]string(nil), current.Dependencies...)
	return &next
}

func cleanDependencies(deps []string) []string {
	out := make([]string, 0, len(deps))
	for _, dep := range deps {
		if dep = strings.TrimSpace(dep); dep != "" {
			out = append(out, dep)
		}
	}
	return out
}

// DiscoverEnvironmentCapability registers provenance for a capability. It does
// not install or authorize it. Repeating the same discovery is idempotent.
func (db *DB) DiscoverEnvironmentCapability(environmentID, toolName, source, implementation, implementationVersion, manifestHash string, dependencies []string, actor string) (*EnvironmentCapability, error) {
	toolName = strings.TrimSpace(toolName)
	source = strings.TrimSpace(source)
	implementation = strings.TrimSpace(implementation)
	manifestHash = strings.TrimSpace(manifestHash)
	if toolName == "" {
		return nil, errors.New("tool_name is required")
	}
	if source == "" && implementation == "" {
		return nil, errors.New("source or implementation is required for provenance")
	}
	current, err := db.GetEnvironmentCapability(environmentID, toolName)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return db.capabilityTransition(environmentID, toolName, []string{""}, &EnvironmentCapability{
			State: CapabilityStateDiscovered, Source: source, Implementation: implementation,
			ImplementationVersion: strings.TrimSpace(implementationVersion), ManifestHash: manifestHash,
			Dependencies: cleanDependencies(dependencies), UpdatedBy: actor,
		}, "capability.discovered")
	case err != nil:
		return nil, err
	}
	if current.State == CapabilityStateRevoked {
		return db.capabilityTransition(environmentID, toolName, []string{CapabilityStateRevoked}, &EnvironmentCapability{
			State: CapabilityStateDiscovered, Source: source, Implementation: implementation,
			ImplementationVersion: strings.TrimSpace(implementationVersion), ManifestHash: manifestHash,
			Dependencies: cleanDependencies(dependencies), UpdatedBy: actor,
		}, "capability.discovered")
	}
	if current.ManifestHash != "" && manifestHash != "" && current.ManifestHash != manifestHash {
		return nil, fmt.Errorf("%w: capability %s already exists with a different manifest hash; replace it", ErrCapabilityTransition, toolName)
	}
	if current.State == CapabilityStateDiscovered {
		return current, nil
	}
	return nil, fmt.Errorf("%w: capability %s is already %s; revoke or replace it", ErrCapabilityTransition, toolName, current.State)
}

// InstallEnvironmentCapability marks a discovered capability as present locally.
// Installation alone does not authorize execution.
func (db *DB) InstallEnvironmentCapability(environmentID, toolName, manifestHash, actor string) (*EnvironmentCapability, error) {
	current, err := db.GetEnvironmentCapability(environmentID, toolName)
	if err != nil {
		return nil, capabilityLookupError(toolName, err)
	}
	manifestHash = strings.TrimSpace(manifestHash)
	if manifestHash != "" && current.ManifestHash != "" && manifestHash != current.ManifestHash {
		return nil, fmt.Errorf("%w: manifest hash does not match discovery; re-discover the capability", ErrCapabilityTransition)
	}
	next := cloneCapability(current)
	next.State = CapabilityStateInstalled
	next.ManifestHash = firstCapabilityValue(manifestHash, current.ManifestHash)
	next.InstalledBy, next.InstalledAt = strings.TrimSpace(actor), time.Now().UTC()
	next.UpdatedBy = actor
	return db.capabilityTransition(environmentID, toolName, []string{CapabilityStateDiscovered}, next, "capability.installed")
}

// BeginEnvironmentCapabilityValidation moves an installed capability into
// validation.
func (db *DB) BeginEnvironmentCapabilityValidation(environmentID, toolName, actor string) (*EnvironmentCapability, error) {
	current, err := db.GetEnvironmentCapability(environmentID, toolName)
	if err != nil {
		return nil, capabilityLookupError(toolName, err)
	}
	next := cloneCapability(current)
	next.State = CapabilityStateValidating
	next.ValidationResult = ""
	next.ValidationDetail = ""
	next.UpdatedBy = actor
	return db.capabilityTransition(environmentID, toolName, []string{CapabilityStateInstalled}, next, "capability.validating")
}

// RecordEnvironmentCapabilityValidation records the validation outcome. A pass
// yields "unverified", which is still not executable; a failure returns the
// capability to "installed".
func (db *DB) RecordEnvironmentCapabilityValidation(environmentID, toolName string, passed bool, detail, actor string) (*EnvironmentCapability, error) {
	current, err := db.GetEnvironmentCapability(environmentID, toolName)
	if err != nil {
		return nil, capabilityLookupError(toolName, err)
	}
	next := cloneCapability(current)
	next.UpdatedBy = actor
	next.ValidatedBy = strings.TrimSpace(actor)
	next.ValidatedAt = time.Now().UTC()
	next.ValidationDetail = strings.TrimSpace(detail)
	event := "capability.validation_failed"
	if passed {
		next.State = CapabilityStateUnverified
		next.ValidationResult = "passed"
		event = "capability.validation_passed"
	} else {
		next.State = CapabilityStateInstalled
		next.ValidationResult = "failed"
	}
	return db.capabilityTransition(environmentID, toolName, []string{CapabilityStateValidating}, next, event)
}

// PromoteEnvironmentCapability marks an unverified capability as verified. It
// still does not execute until approved and activated.
func (db *DB) PromoteEnvironmentCapability(environmentID, toolName, actor string) (*EnvironmentCapability, error) {
	current, err := db.GetEnvironmentCapability(environmentID, toolName)
	if err != nil {
		return nil, capabilityLookupError(toolName, err)
	}
	next := cloneCapability(current)
	next.State = CapabilityStateVerified
	next.UpdatedBy = actor
	return db.capabilityTransition(environmentID, toolName, []string{CapabilityStateUnverified}, next, "capability.promoted")
}

// ApproveEnvironmentCapability records explicit human authorization.
func (db *DB) ApproveEnvironmentCapability(environmentID, toolName, note, actor string) (*EnvironmentCapability, error) {
	current, err := db.GetEnvironmentCapability(environmentID, toolName)
	if err != nil {
		return nil, capabilityLookupError(toolName, err)
	}
	next := cloneCapability(current)
	next.State = CapabilityStateApproved
	next.ApprovedBy, next.ApprovedAt = strings.TrimSpace(actor), time.Now().UTC()
	next.Note = strings.TrimSpace(note)
	next.UpdatedBy = actor
	return db.capabilityTransition(environmentID, toolName, []string{CapabilityStateVerified}, next, "capability.approved")
}

// ActivateEnvironmentCapability makes an approved capability executable.
func (db *DB) ActivateEnvironmentCapability(environmentID, toolName, actor string) (*EnvironmentCapability, error) {
	current, err := db.GetEnvironmentCapability(environmentID, toolName)
	if err != nil {
		return nil, capabilityLookupError(toolName, err)
	}
	next := cloneCapability(current)
	next.State = CapabilityStateActive
	next.ActivatedBy, next.ActivatedAt = strings.TrimSpace(actor), time.Now().UTC()
	next.UpdatedBy = actor
	return db.capabilityTransition(environmentID, toolName, []string{CapabilityStateApproved}, next, "capability.activated")
}

// QuarantineEnvironmentCapability removes a capability from execution while
// remembering the state it can be restored to.
func (db *DB) QuarantineEnvironmentCapability(environmentID, toolName, reason, actor string) (*EnvironmentCapability, error) {
	current, err := db.GetEnvironmentCapability(environmentID, toolName)
	if err != nil {
		return nil, capabilityLookupError(toolName, err)
	}
	next := cloneCapability(current)
	next.QuarantinedFrom = current.State
	next.State = CapabilityStateQuarantined
	next.Reason = strings.TrimSpace(reason)
	next.UpdatedBy = actor
	updated, err := db.capabilityTransition(environmentID, toolName,
		[]string{CapabilityStateDiscovered, CapabilityStateInstalled, CapabilityStateValidating,
			CapabilityStateUnverified, CapabilityStateVerified, CapabilityStateApproved, CapabilityStateActive},
		next, "capability.quarantined")
	if err != nil {
		return nil, err
	}
	if _, err := db.InvalidateEnvironmentApprovalsForTool(environmentID, toolName, "capability quarantined", actor); err != nil {
		return nil, err
	}
	return updated, nil
}

// RestoreEnvironmentCapability returns a quarantined capability to the state it
// held before quarantine.
func (db *DB) RestoreEnvironmentCapability(environmentID, toolName, actor string) (*EnvironmentCapability, error) {
	current, err := db.GetEnvironmentCapability(environmentID, toolName)
	if err != nil {
		return nil, capabilityLookupError(toolName, err)
	}
	target := current.QuarantinedFrom
	if target == "" || target == CapabilityStateQuarantined || target == CapabilityStateRevoked {
		target = CapabilityStateInstalled
	}
	next := cloneCapability(current)
	next.State = target
	next.QuarantinedFrom = ""
	next.UpdatedBy = actor
	return db.capabilityTransition(environmentID, toolName, []string{CapabilityStateQuarantined}, next, "capability.restored")
}

// RevokeEnvironmentCapability removes execution authority permanently for this
// revision. A revoked capability can be discovered again or replaced.
func (db *DB) RevokeEnvironmentCapability(environmentID, toolName, reason, actor string) (*EnvironmentCapability, error) {
	current, err := db.GetEnvironmentCapability(environmentID, toolName)
	if err != nil {
		return nil, capabilityLookupError(toolName, err)
	}
	next := cloneCapability(current)
	next.State = CapabilityStateRevoked
	next.Reason = strings.TrimSpace(reason)
	next.UpdatedBy = actor
	updated, err := db.capabilityTransition(environmentID, toolName,
		[]string{CapabilityStateDiscovered, CapabilityStateInstalled, CapabilityStateValidating,
			CapabilityStateUnverified, CapabilityStateVerified, CapabilityStateApproved, CapabilityStateActive,
			CapabilityStateQuarantined},
		next, "capability.revoked")
	if err != nil {
		return nil, err
	}
	if _, err := db.InvalidateEnvironmentApprovalsForTool(environmentID, toolName, "capability revoked", actor); err != nil {
		return nil, err
	}
	return updated, nil
}

// ReplaceEnvironmentCapability revokes the current revision and discovers a new
// implementation revision under the same environment capability identity. The
// replacement starts at "discovered", so it must be installed, validated,
// promoted, approved and activated again.
func (db *DB) ReplaceEnvironmentCapability(environmentID, toolName, source, implementation, implementationVersion, manifestHash string, dependencies []string, reason, actor string) (*EnvironmentCapability, error) {
	current, err := db.GetEnvironmentCapability(environmentID, toolName)
	if err != nil {
		return nil, capabilityLookupError(toolName, err)
	}
	if strings.TrimSpace(implementationVersion) == "" && strings.TrimSpace(manifestHash) == "" {
		return nil, errors.New("replacement needs an implementation version or manifest hash")
	}
	source = firstCapabilityValue(source, current.Source)
	implementation = firstCapabilityValue(implementation, current.Implementation)
	if source == "" && implementation == "" {
		return nil, errors.New("replacement needs source or implementation provenance")
	}
	if strings.TrimSpace(reason) == "" {
		reason = "replaced by " + firstCapabilityValue(strings.TrimSpace(implementationVersion), strings.TrimSpace(manifestHash))
	}
	if _, err := db.RevokeEnvironmentCapability(environmentID, toolName, reason, actor); err != nil {
		return nil, err
	}
	return db.DiscoverEnvironmentCapability(environmentID, toolName, source, implementation, implementationVersion, manifestHash, dependencies, actor)
}

func capabilityLookupError(toolName string, err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: %s", ErrCapabilityNotFound, toolName)
	}
	return err
}

func firstCapabilityValue(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}
