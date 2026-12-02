package artex

import (
	"sync"
	"testing"
)

type memAuditStorage struct {
	mu      sync.Mutex
	entries []*AuditEntry
}

func (s *memAuditStorage) InsertAuditEntry(e *AuditEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clone := *e
	s.entries = append(s.entries, &clone)
	return nil
}

func (s *memAuditStorage) ListAuditEntries(engagementID string, limit int) ([]*AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*AuditEntry
	for _, e := range s.entries {
		if e.EngagementID == engagementID {
			out = append(out, e)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *memAuditStorage) ListAuditEntriesByExecution(executionID string) ([]*AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*AuditEntry
	for _, e := range s.entries {
		if e.ExecutionID == executionID {
			out = append(out, e)
		}
	}
	return out, nil
}

func TestAuditLog_Record(t *testing.T) {
	store := &memAuditStorage{}
	audit := NewAuditLog(store, nil)
	audit.Record(&AuditEntry{
		EventType:    EventToolExecution,
		Actor:        ActorModel,
		ToolName:     "nmap",
		EngagementID: "eng-1",
	})
	if len(store.entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(store.entries))
	}
	e := store.entries[0]
	if e.ID == "" {
		t.Fatal("expected non-empty ID")
	}
	if e.Timestamp.IsZero() {
		t.Fatal("expected non-zero timestamp")
	}
	if e.EventType != EventToolExecution {
		t.Fatalf("expected %s, got %s", EventToolExecution, e.EventType)
	}
}

func TestAuditLog_RecordPolicyDecision(t *testing.T) {
	store := &memAuditStorage{}
	audit := NewAuditLog(store, nil)

	pd := &PolicyDecision{
		Allowed:     false,
		Reason:      "out of scope",
		PolicyID:    "deny-oos",
		Constraints: []string{"network:none"},
	}
	audit.RecordPolicyDecision(pd, "nmap", "exec-1", "eng-1", "192.168.1.1")

	if len(store.entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(store.entries))
	}
	e := store.entries[0]
	if e.EventType != EventPolicyDecision {
		t.Fatalf("expected %s, got %s", EventPolicyDecision, e.EventType)
	}
	if e.Decision != DecisionDenied {
		t.Fatalf("expected %s, got %s", DecisionDenied, e.Decision)
	}
}

func TestAuditLog_RecordApprovalRequired(t *testing.T) {
	store := &memAuditStorage{}
	audit := NewAuditLog(store, nil)

	pd := &PolicyDecision{
		Allowed:          false,
		RequiresApproval: true,
		Reason:           "high risk",
		PolicyID:         "approve-high",
	}
	audit.RecordPolicyDecision(pd, "sqlmap", "", "eng-1", "10.0.0.1")

	e := store.entries[0]
	if e.Decision != DecisionApprovalRequired {
		t.Fatalf("expected %s, got %s", DecisionApprovalRequired, e.Decision)
	}
}

func TestAuditLog_NilStorage(t *testing.T) {
	audit := NewAuditLog(nil, nil)
	audit.Record(&AuditEntry{EventType: EventToolExecution})

	entries, err := audit.ListByEngagement("eng-1", 10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if entries != nil {
		t.Fatal("expected nil entries from nil storage")
	}
}

func TestAuditLog_ListByExecution(t *testing.T) {
	store := &memAuditStorage{}
	audit := NewAuditLog(store, nil)

	audit.Record(&AuditEntry{EventType: EventToolExecution, ExecutionID: "exec-1", EngagementID: "eng-1"})
	audit.Record(&AuditEntry{EventType: EventScopeCheck, ExecutionID: "exec-1", EngagementID: "eng-1"})
	audit.Record(&AuditEntry{EventType: EventToolExecution, ExecutionID: "exec-2", EngagementID: "eng-1"})

	entries, err := audit.ListByExecution("exec-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries for exec-1, got %d", len(entries))
	}
}
