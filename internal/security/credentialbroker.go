package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

const (
	MaxCredentialDuration     = 1 * time.Hour
	DefaultCredentialDuration = 15 * time.Minute
)

var (
	ErrCredentialNotFound = errors.New("credential not found")
	ErrCredentialExpired  = errors.New("credential expired")
	ErrCredentialRevoked  = errors.New("credential revoked")
)

// IssuedCredential represents a scoped, time-limited credential.
type IssuedCredential struct {
	ID           string     `json:"id"`
	EngagementID string     `json:"engagement_id"`
	ToolName     string     `json:"tool_name"`
	ExecutionID  string     `json:"execution_id"`
	Scope        []string   `json:"scope"`
	IssuedAt     time.Time  `json:"issued_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	Revoked      bool       `json:"revoked"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokeReason string     `json:"revoke_reason,omitempty"`
}

func (c *IssuedCredential) Valid() bool {
	return c != nil && !c.Revoked && time.Now().Before(c.ExpiresAt)
}

// CredentialRequest describes what credential to issue.
type CredentialRequest struct {
	EngagementID string
	ToolName     string
	ExecutionID  string
	Scope        []string
	MaxDuration  time.Duration
}

func (r *CredentialRequest) validate() error {
	if strings.TrimSpace(r.EngagementID) == "" {
		return errors.New("credential request: engagement_id is required")
	}
	if strings.TrimSpace(r.ToolName) == "" {
		return errors.New("credential request: tool_name is required")
	}
	if strings.TrimSpace(r.ExecutionID) == "" {
		return errors.New("credential request: execution_id is required")
	}
	if len(r.Scope) == 0 {
		return errors.New("credential request: scope must not be empty")
	}
	return nil
}

// CredentialStorage persists issued credentials.
type CredentialStorage interface {
	InsertCredential(c *IssuedCredential) error
	GetCredential(id string) (*IssuedCredential, error)
	RevokeCredential(id, reason string, revokedAt time.Time) error
	RevokeAllCredentials(engagementID string, reason string, revokedAt time.Time) (int64, error)
	CleanupExpiredCredentials(now time.Time) (int64, error)
}

// AuditFunc is a callback for recording security audit events without coupling to a specific audit implementation.
type AuditFunc func(category, action, reason string, detail map[string]interface{})

// CredentialBroker manages scoped, short-lived credentials for tool executions.
type CredentialBroker struct {
	storage CredentialStorage
	auditFn AuditFunc
	logger  *zap.Logger
	mu      sync.Mutex
	active  map[string]*IssuedCredential
}

// NewCredentialBroker creates a broker backed by the given storage.
func NewCredentialBroker(storage CredentialStorage, auditFn AuditFunc, logger *zap.Logger) *CredentialBroker {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &CredentialBroker{
		storage: storage,
		auditFn: auditFn,
		logger:  logger,
		active:  make(map[string]*IssuedCredential),
	}
}

// Issue creates a scoped credential for a tool execution.
func (b *CredentialBroker) Issue(req *CredentialRequest) (*IssuedCredential, error) {
	if b == nil {
		return nil, errors.New("credential broker is nil")
	}
	if err := req.validate(); err != nil {
		return nil, err
	}

	dur := req.MaxDuration
	if dur <= 0 {
		dur = DefaultCredentialDuration
	}
	if dur > MaxCredentialDuration {
		dur = MaxCredentialDuration
	}

	now := time.Now().UTC()
	cred := &IssuedCredential{
		ID:           uuid.NewString(),
		EngagementID: strings.TrimSpace(req.EngagementID),
		ToolName:     strings.TrimSpace(req.ToolName),
		ExecutionID:  strings.TrimSpace(req.ExecutionID),
		Scope:        req.Scope,
		IssuedAt:     now,
		ExpiresAt:    now.Add(dur),
	}

	if b.storage != nil {
		if err := b.storage.InsertCredential(cred); err != nil {
			return nil, fmt.Errorf("failed to persist credential: %w", err)
		}
	}

	b.mu.Lock()
	b.active[cred.ID] = cred
	b.mu.Unlock()

	if b.auditFn != nil {
		scopeJSON, _ := json.Marshal(cred.Scope)
		b.auditFn("credential", "issue", "credential issued", map[string]interface{}{
			"credential_id": cred.ID,
			"engagement_id": cred.EngagementID,
			"tool_name":     cred.ToolName,
			"execution_id":  cred.ExecutionID,
			"scope":         string(scopeJSON),
		})
	}

	b.logger.Info("credential issued",
		zap.String("id", cred.ID),
		zap.String("tool", cred.ToolName),
		zap.String("engagement", cred.EngagementID),
		zap.Duration("ttl", dur),
	)
	return cred, nil
}

// Validate checks whether a credential is still valid.
func (b *CredentialBroker) Validate(id string) (*IssuedCredential, error) {
	if b == nil {
		return nil, ErrCredentialNotFound
	}

	b.mu.Lock()
	cached, ok := b.active[id]
	b.mu.Unlock()

	if ok {
		if cached.Revoked {
			return nil, ErrCredentialRevoked
		}
		if !time.Now().Before(cached.ExpiresAt) {
			return nil, ErrCredentialExpired
		}
		return cached, nil
	}

	if b.storage == nil {
		return nil, ErrCredentialNotFound
	}
	cred, err := b.storage.GetCredential(id)
	if err != nil {
		return nil, err
	}
	if cred == nil {
		return nil, ErrCredentialNotFound
	}
	if cred.Revoked {
		return nil, ErrCredentialRevoked
	}
	if !time.Now().Before(cred.ExpiresAt) {
		return nil, ErrCredentialExpired
	}
	return cred, nil
}

// Revoke marks a credential as revoked.
func (b *CredentialBroker) Revoke(id, reason string) error {
	if b == nil {
		return ErrCredentialNotFound
	}
	now := time.Now().UTC()

	b.mu.Lock()
	if cached, ok := b.active[id]; ok {
		cached.Revoked = true
		cached.RevokedAt = &now
		cached.RevokeReason = reason
	}
	b.mu.Unlock()

	var engagementID string
	if b.storage != nil {
		if cred, err := b.storage.GetCredential(id); err == nil && cred != nil {
			engagementID = cred.EngagementID
		}
		if err := b.storage.RevokeCredential(id, reason, now); err != nil {
			return fmt.Errorf("failed to revoke credential: %w", err)
		}
	}

	if b.auditFn != nil {
		b.auditFn("credential", "revoke", reason, map[string]interface{}{
			"credential_id": id,
			"engagement_id": engagementID,
		})
	}

	b.logger.Info("credential revoked", zap.String("id", id), zap.String("reason", reason))
	return nil
}

// RevokeAll revokes all active credentials for an engagement.
func (b *CredentialBroker) RevokeAll(engagementID, reason string) (int, error) {
	if b == nil {
		return 0, nil
	}
	now := time.Now().UTC()

	b.mu.Lock()
	var localCount int
	for _, c := range b.active {
		if c.EngagementID == engagementID && !c.Revoked {
			c.Revoked = true
			c.RevokedAt = &now
			c.RevokeReason = reason
			localCount++
		}
	}
	b.mu.Unlock()

	var dbCount int64
	if b.storage != nil {
		var err error
		dbCount, err = b.storage.RevokeAllCredentials(engagementID, reason, now)
		if err != nil {
			return localCount, fmt.Errorf("failed to revoke credentials: %w", err)
		}
	}

	if b.auditFn != nil {
		b.auditFn("credential", "revoke_all", fmt.Sprintf("bulk revoke: %s", reason), map[string]interface{}{
			"engagement_id": engagementID,
		})
	}

	total := int(dbCount)
	if total < localCount {
		total = localCount
	}
	b.logger.Info("credentials revoked for engagement",
		zap.String("engagement", engagementID),
		zap.Int("count", total),
	)
	return total, nil
}

// CleanupExpired removes expired credentials from the in-memory cache and storage.
func (b *CredentialBroker) CleanupExpired() (int, error) {
	if b == nil {
		return 0, nil
	}
	now := time.Now().UTC()

	b.mu.Lock()
	for id, c := range b.active {
		if !now.Before(c.ExpiresAt) || c.Revoked {
			delete(b.active, id)
		}
	}
	b.mu.Unlock()

	if b.storage == nil {
		return 0, nil
	}
	n, err := b.storage.CleanupExpiredCredentials(now)
	return int(n), err
}

// MarshalScope serializes a scope slice to JSON for storage.
func MarshalScope(s []string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// UnmarshalScope deserializes a scope JSON string.
func UnmarshalScope(raw string) []string {
	var s []string
	_ = json.Unmarshal([]byte(raw), &s)
	return s
}
