package artex

import (
	"sync"
	"testing"
	"time"
)

type memCredentialStorage struct {
	mu    sync.Mutex
	creds map[string]*IssuedCredential
}

func newMemCredentialStorage() *memCredentialStorage {
	return &memCredentialStorage{creds: make(map[string]*IssuedCredential)}
}

func (s *memCredentialStorage) InsertCredential(c *IssuedCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clone := *c
	clone.Scope = append([]string(nil), c.Scope...)
	s.creds[c.ID] = &clone
	return nil
}

func (s *memCredentialStorage) GetCredential(id string) (*IssuedCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.creds[id]
	if !ok {
		return nil, ErrCredentialNotFound
	}
	clone := *c
	return &clone, nil
}

func (s *memCredentialStorage) RevokeCredential(id, reason string, revokedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.creds[id]
	if !ok {
		return ErrCredentialNotFound
	}
	c.Revoked = true
	c.RevokedAt = &revokedAt
	c.RevokeReason = reason
	return nil
}

func (s *memCredentialStorage) RevokeAllCredentials(engagementID string, reason string, revokedAt time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var count int64
	for _, c := range s.creds {
		if c.EngagementID == engagementID && !c.Revoked {
			c.Revoked = true
			c.RevokedAt = &revokedAt
			c.RevokeReason = reason
			count++
		}
	}
	return count, nil
}

func (s *memCredentialStorage) CleanupExpiredCredentials(now time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var count int64
	for _, c := range s.creds {
		if !c.Revoked && !now.Before(c.ExpiresAt) {
			c.Revoked = true
			c.RevokeReason = "expired"
			count++
		}
	}
	return count, nil
}

func TestCredentialBroker_IssueAndValidate(t *testing.T) {
	store := newMemCredentialStorage()
	broker := NewCredentialBroker(store, nil, nil)

	cred, err := broker.Issue(&CredentialRequest{
		EngagementID: "eng-1",
		ToolName:     "nmap",
		ExecutionID:  "exec-1",
		Scope:        []string{"10.0.0.0/24"},
		MaxDuration:  5 * time.Minute,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cred.ID == "" {
		t.Fatal("expected non-empty ID")
	}
	if !cred.Valid() {
		t.Fatal("expected credential to be valid")
	}

	validated, err := broker.Validate(cred.ID)
	if err != nil {
		t.Fatalf("unexpected error validating: %v", err)
	}
	if validated.ToolName != "nmap" {
		t.Fatalf("expected nmap, got %s", validated.ToolName)
	}
}

func TestCredentialBroker_MaxDurationCap(t *testing.T) {
	store := newMemCredentialStorage()
	broker := NewCredentialBroker(store, nil, nil)

	cred, err := broker.Issue(&CredentialRequest{
		EngagementID: "eng-1",
		ToolName:     "nmap",
		ExecutionID:  "exec-1",
		Scope:        []string{"10.0.0.0/24"},
		MaxDuration:  24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	ttl := cred.ExpiresAt.Sub(cred.IssuedAt)
	if ttl > MaxCredentialDuration+time.Second {
		t.Fatalf("expected TTL capped at %v, got %v", MaxCredentialDuration, ttl)
	}
}

func TestCredentialBroker_Revoke(t *testing.T) {
	store := newMemCredentialStorage()
	broker := NewCredentialBroker(store, nil, nil)

	cred, _ := broker.Issue(&CredentialRequest{
		EngagementID: "eng-1",
		ToolName:     "nmap",
		ExecutionID:  "exec-1",
		Scope:        []string{"10.0.0.0/24"},
	})

	if err := broker.Revoke(cred.ID, "engagement ended"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	_, err := broker.Validate(cred.ID)
	if err != ErrCredentialRevoked {
		t.Fatalf("expected ErrCredentialRevoked, got %v", err)
	}
}

func TestCredentialBroker_RevokeAll(t *testing.T) {
	store := newMemCredentialStorage()
	broker := NewCredentialBroker(store, nil, nil)

	for i := 0; i < 3; i++ {
		broker.Issue(&CredentialRequest{
			EngagementID: "eng-1",
			ToolName:     "tool",
			ExecutionID:  "exec-" + string(rune('1'+i)),
			Scope:        []string{"10.0.0.0/24"},
		})
	}
	broker.Issue(&CredentialRequest{
		EngagementID: "eng-2",
		ToolName:     "tool",
		ExecutionID:  "exec-other",
		Scope:        []string{"10.0.0.0/24"},
	})

	n, err := broker.RevokeAll("eng-1", "cleanup")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != 3 {
		t.Fatalf("expected 3 revoked, got %d", n)
	}
}

func TestCredentialBroker_ValidationErrors(t *testing.T) {
	store := newMemCredentialStorage()
	broker := NewCredentialBroker(store, nil, nil)

	_, err := broker.Issue(&CredentialRequest{
		ToolName:    "nmap",
		ExecutionID: "exec-1",
		Scope:       []string{"10.0.0.0/24"},
	})
	if err == nil {
		t.Fatal("expected error for missing engagement_id")
	}

	_, err = broker.Issue(&CredentialRequest{
		EngagementID: "eng-1",
		ToolName:     "nmap",
		ExecutionID:  "exec-1",
	})
	if err == nil {
		t.Fatal("expected error for empty scope")
	}
}

func TestCredentialBroker_CleanupExpired(t *testing.T) {
	store := newMemCredentialStorage()
	broker := NewCredentialBroker(store, nil, nil)

	cred, _ := broker.Issue(&CredentialRequest{
		EngagementID: "eng-1",
		ToolName:     "nmap",
		ExecutionID:  "exec-1",
		Scope:        []string{"10.0.0.0/24"},
		MaxDuration:  1 * time.Millisecond,
	})

	time.Sleep(5 * time.Millisecond)

	_, err := broker.Validate(cred.ID)
	if err != ErrCredentialExpired {
		t.Fatalf("expected ErrCredentialExpired, got %v", err)
	}

	n, err := broker.CleanupExpired()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 cleaned up, got %d", n)
	}
}
