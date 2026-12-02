package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

var (
	ErrToolNotRegistered = errors.New("tool not registered")
	ErrToolNotApproved   = errors.New("tool not approved")
	ErrToolHashMismatch  = errors.New("tool binary hash does not match registered hash")
)

// ToolIntegrityEntry is an approved tool with version pinning and permission declarations.
type ToolIntegrityEntry struct {
	Name           string    `json:"name"`
	Version        string    `json:"version"`
	SHA256         string    `json:"sha256"`
	Permissions    []string  `json:"permissions"`
	MaxRiskScore   float64   `json:"max_risk_score"`
	Approved       bool      `json:"approved"`
	ApprovedBy     string    `json:"approved_by"`
	ApprovedAt     time.Time `json:"approved_at"`
	LastAssessed   time.Time `json:"last_assessed"`
	AssessmentHash string    `json:"assessment_hash"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// ToolIntegrityStorage persists registry entries.
type ToolIntegrityStorage interface {
	UpsertToolRegistryEntry(e *ToolIntegrityEntry) error
	GetToolRegistryEntry(name, version string) (*ToolIntegrityEntry, error)
	GetToolRegistryLatestApproved(name string) (*ToolIntegrityEntry, error)
	ListToolRegistryEntries(approvedOnly bool) ([]*ToolIntegrityEntry, error)
	RevokeToolRegistryEntry(name, version, reason string) error
}

// ToolIntegrityRegistry manages approved tool versions with hash pinning.
type ToolIntegrityRegistry struct {
	storage ToolIntegrityStorage
	logger  *zap.Logger
	mu      sync.RWMutex
	cache   map[string]*ToolIntegrityEntry
}

// NewToolIntegrityRegistry creates a tool integrity registry backed by the given storage.
func NewToolIntegrityRegistry(storage ToolIntegrityStorage, logger *zap.Logger) *ToolIntegrityRegistry {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &ToolIntegrityRegistry{
		storage: storage,
		logger:  logger,
		cache:   make(map[string]*ToolIntegrityEntry),
	}
}

// Register adds or updates a tool entry. It does not approve it.
func (r *ToolIntegrityRegistry) Register(entry *ToolIntegrityEntry) error {
	if r == nil || r.storage == nil {
		return errors.New("tool integrity registry not initialized")
	}
	entry.Name = strings.TrimSpace(entry.Name)
	entry.Version = strings.TrimSpace(entry.Version)
	if entry.Name == "" || entry.Version == "" {
		return errors.New("tool name and version are required")
	}
	now := time.Now().UTC()
	entry.CreatedAt = now
	entry.UpdatedAt = now
	if err := r.storage.UpsertToolRegistryEntry(entry); err != nil {
		return fmt.Errorf("failed to register tool: %w", err)
	}
	r.mu.Lock()
	r.cache[entry.Name+"@"+entry.Version] = entry
	r.mu.Unlock()
	return nil
}

// Approve marks a tool entry as approved.
func (r *ToolIntegrityRegistry) Approve(name, version, approvedBy string) error {
	if r == nil || r.storage == nil {
		return errors.New("tool integrity registry not initialized")
	}
	entry, err := r.storage.GetToolRegistryEntry(name, version)
	if err != nil {
		return err
	}
	if entry == nil {
		return ErrToolNotRegistered
	}
	entry.Approved = true
	entry.ApprovedBy = approvedBy
	entry.ApprovedAt = time.Now().UTC()
	entry.UpdatedAt = entry.ApprovedAt
	if err := r.storage.UpsertToolRegistryEntry(entry); err != nil {
		return fmt.Errorf("failed to approve tool: %w", err)
	}
	r.mu.Lock()
	r.cache[name+"@"+version] = entry
	r.mu.Unlock()
	return nil
}

// Revoke marks a tool entry as not approved.
func (r *ToolIntegrityRegistry) Revoke(name, version, reason string) error {
	if r == nil || r.storage == nil {
		return errors.New("tool integrity registry not initialized")
	}
	if err := r.storage.RevokeToolRegistryEntry(name, version, reason); err != nil {
		return err
	}
	r.mu.Lock()
	delete(r.cache, name+"@"+version)
	r.mu.Unlock()
	return nil
}

// Validate checks if a tool is registered, approved, and its hash matches.
func (r *ToolIntegrityRegistry) Validate(name, currentSHA256 string) (*ToolIntegrityEntry, error) {
	if r == nil || r.storage == nil {
		return nil, errors.New("tool integrity registry not initialized")
	}
	entry, err := r.storage.GetToolRegistryLatestApproved(name)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, ErrToolNotRegistered
	}
	if !entry.Approved {
		return entry, ErrToolNotApproved
	}
	if entry.SHA256 != "" && currentSHA256 != "" && entry.SHA256 != currentSHA256 {
		return entry, ErrToolHashMismatch
	}
	return entry, nil
}

// List returns all registered tools.
func (r *ToolIntegrityRegistry) List(approvedOnly bool) ([]*ToolIntegrityEntry, error) {
	if r == nil || r.storage == nil {
		return nil, nil
	}
	return r.storage.ListToolRegistryEntries(approvedOnly)
}

// IntegrityPermissionsJSON serializes a permission list for storage.
func IntegrityPermissionsJSON(perms []string) string {
	b, _ := json.Marshal(perms)
	return string(b)
}

// ParseIntegrityPermissions deserializes a permission list from storage.
func ParseIntegrityPermissions(raw string) []string {
	var out []string
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}
