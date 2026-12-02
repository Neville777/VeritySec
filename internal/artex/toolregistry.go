package artex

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

// ToolRegistryEntry is an approved tool with version pinning and permission declarations.
type ToolRegistryEntry struct {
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

// ToolRegistryStorage persists registry entries.
type ToolRegistryStorage interface {
	UpsertToolRegistryEntry(e *ToolRegistryEntry) error
	GetToolRegistryEntry(name, version string) (*ToolRegistryEntry, error)
	GetToolRegistryLatestApproved(name string) (*ToolRegistryEntry, error)
	ListToolRegistryEntries(approvedOnly bool) ([]*ToolRegistryEntry, error)
	RevokeToolRegistryEntry(name, version, reason string) error
}

// ToolRegistry manages approved tool versions.
type ToolRegistry struct {
	storage ToolRegistryStorage
	logger  *zap.Logger
	mu      sync.RWMutex
	cache   map[string]*ToolRegistryEntry // keyed by "name@version"
}

// NewToolRegistry creates a tool registry backed by the given storage.
func NewToolRegistry(storage ToolRegistryStorage, logger *zap.Logger) *ToolRegistry {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &ToolRegistry{
		storage: storage,
		logger:  logger,
		cache:   make(map[string]*ToolRegistryEntry),
	}
}

// Register adds or updates a tool entry. It does not approve it.
func (r *ToolRegistry) Register(entry *ToolRegistryEntry) error {
	if r == nil || r.storage == nil {
		return errors.New("tool registry not initialized")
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
func (r *ToolRegistry) Approve(name, version, approvedBy string) error {
	if r == nil || r.storage == nil {
		return errors.New("tool registry not initialized")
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
func (r *ToolRegistry) Revoke(name, version, reason string) error {
	if r == nil || r.storage == nil {
		return errors.New("tool registry not initialized")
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
func (r *ToolRegistry) Validate(name, currentSHA256 string) (*ToolRegistryEntry, error) {
	if r == nil || r.storage == nil {
		return nil, errors.New("tool registry not initialized")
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
func (r *ToolRegistry) List(approvedOnly bool) ([]*ToolRegistryEntry, error) {
	if r == nil || r.storage == nil {
		return nil, nil
	}
	return r.storage.ListToolRegistryEntries(approvedOnly)
}

// PermissionsJSON serializes a permission list for storage.
func PermissionsJSON(perms []string) string {
	b, _ := json.Marshal(perms)
	return string(b)
}

// ParsePermissions deserializes a permission list from storage.
func ParsePermissions(raw string) []string {
	var out []string
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}
