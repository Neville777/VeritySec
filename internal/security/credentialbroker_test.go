package security

import (
	"sync"
	"testing"
	"time"
)

type memCredentialStore struct {
	mu    sync.Mutex
	creds map[string]*IssuedCredential
}

func newMemCredentialStore() *memCredentialStore {
	return &memCredentialStore{creds: make(map[string]*IssuedCredential)}
}

func (m *memCredentialStore) InsertCredential(c *IssuedCredential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.creds[c.ID] = c
	return nil
}

func (m *memCredentialStore) GetCredential(id string) (*IssuedCredential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok {
		return nil, nil
	}
	return c, nil
}

func (m *memCredentialStore) RevokeCredential(id, reason string, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.creds[id]; ok {
		c.Revoked = true
		c.RevokedAt = &revokedAt
		c.RevokeReason = reason
	}
	return nil
}

func (m *memCredentialStore) RevokeAllCredentials(engagementID string, reason string, revokedAt time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var count int64
	for _, c := range m.creds {
		if c.EngagementID == engagementID {
			c.Revoked = true
			c.RevokedAt = &revokedAt
			c.RevokeReason = reason
			count++
		}
	}
	return count, nil
}

func (m *memCredentialStore) CleanupExpiredCredentials(now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var removed int64
	for id, c := range m.creds {
		if c.ExpiresAt.Before(now) {
			delete(m.creds, id)
			removed++
		}
	}
	return removed, nil
}

func noopAudit(category, action, reason string, detail map[string]interface{}) {}

func TestCredentialBroker_IssueAndValidate(t *testing.T) {
	store := newMemCredentialStore()
	broker := NewCredentialBroker(store, noopAudit, nil)

	cred, err := broker.Issue(&CredentialRequest{
		EngagementID: "eng-1",
		ExecutionID:  "exec-1",
		ToolName:     "nmap",
		Scope:        []string{"network:scan", "port:1-1024"},
		MaxDuration:  5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("failed to issue credential: %v", err)
	}
	if cred.ID == "" {
		t.Fatal("expected non-empty credential ID")
	}

	validated, err := broker.Validate(cred.ID)
	if err != nil {
		t.Fatalf("failed to validate: %v", err)
	}
	if validated == nil || !validated.Valid() {
		t.Fatal("expected credential to be valid")
	}
}

func TestCredentialBroker_RevokeInvalidates(t *testing.T) {
	store := newMemCredentialStore()
	broker := NewCredentialBroker(store, noopAudit, nil)

	cred, err := broker.Issue(&CredentialRequest{
		EngagementID: "eng-1",
		ExecutionID:  "exec-1",
		ToolName:     "nmap",
		Scope:        []string{"network:scan"},
		MaxDuration:  5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := broker.Revoke(cred.ID, "test revocation"); err != nil {
		t.Fatal(err)
	}

	validated, err := broker.Validate(cred.ID)
	if err == nil && validated != nil && validated.Valid() {
		t.Fatal("expected revoked credential to be invalid")
	}
}

func TestCredentialBroker_ExpiredInvalid(t *testing.T) {
	store := newMemCredentialStore()
	broker := NewCredentialBroker(store, noopAudit, nil)

	cred, err := broker.Issue(&CredentialRequest{
		EngagementID: "eng-1",
		ExecutionID:  "exec-1",
		ToolName:     "nmap",
		Scope:        []string{"network:scan"},
		MaxDuration:  1 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(5 * time.Millisecond)

	validated, err := broker.Validate(cred.ID)
	if err == nil && validated != nil && validated.Valid() {
		t.Fatal("expected expired credential to be invalid")
	}
}

func TestCredentialBroker_RevokeAll(t *testing.T) {
	store := newMemCredentialStore()
	broker := NewCredentialBroker(store, noopAudit, nil)

	for i := 0; i < 3; i++ {
		_, err := broker.Issue(&CredentialRequest{
			EngagementID: "eng-batch",
			ExecutionID:  "exec-batch",
			ToolName:     "nmap",
			Scope:        []string{"network:scan"},
			MaxDuration:  5 * time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	count, err := broker.RevokeAll("eng-batch", "batch cleanup")
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("expected 3 revoked, got %d", count)
	}
}

func TestMarshalUnmarshalScope(t *testing.T) {
	scopes := []string{"network:scan", "port:1-1024", "protocol:tcp"}
	marshaled := MarshalScope(scopes)
	if marshaled == "" {
		t.Fatal("expected non-empty marshaled scope")
	}
	unmarshaled := UnmarshalScope(marshaled)
	if len(unmarshaled) != len(scopes) {
		t.Fatalf("expected %d scopes, got %d", len(scopes), len(unmarshaled))
	}
	for i, s := range scopes {
		if unmarshaled[i] != s {
			t.Fatalf("scope mismatch at %d: expected %q, got %q", i, s, unmarshaled[i])
		}
	}
}
