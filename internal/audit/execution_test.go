package audit

import (
	"sync"
	"testing"
)

type memExecAuditStore struct {
	mu      sync.Mutex
	entries []*ExecutionAuditEntry
}

func (m *memExecAuditStore) InsertAuditEntry(e *ExecutionAuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = append(m.entries, e)
	return nil
}

func (m *memExecAuditStore) ListAuditEntries(engagementID string, limit int) ([]*ExecutionAuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*ExecutionAuditEntry
	for _, e := range m.entries {
		if e.EngagementID == engagementID {
			out = append(out, e)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (m *memExecAuditStore) ListAuditEntriesByExecution(executionID string) ([]*ExecutionAuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*ExecutionAuditEntry
	for _, e := range m.entries {
		if e.ExecutionID == executionID {
			out = append(out, e)
		}
	}
	return out, nil
}

func TestExecutionAuditLog_Record(t *testing.T) {
	store := &memExecAuditStore{}
	log := NewExecutionAuditLog(store, nil, nil)

	log.Record(&ExecutionAuditEntry{
		EventType:    ExecEventPolicyDecision,
		Actor:        ExecActorSystem,
		ToolName:     "nmap",
		ExecutionID:  "exec-1",
		EngagementID: "eng-1",
		Decision:     ExecDecisionAllowed,
		Reason:       "in scope",
	})

	if len(store.entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(store.entries))
	}
	e := store.entries[0]
	if e.ID == "" {
		t.Fatal("expected auto-generated ID")
	}
	if e.Timestamp.IsZero() {
		t.Fatal("expected auto-set timestamp")
	}
	if e.EventType != ExecEventPolicyDecision {
		t.Fatalf("expected event type %s, got %s", ExecEventPolicyDecision, e.EventType)
	}
}

func TestExecutionAuditLog_NilSafe(t *testing.T) {
	var log *ExecutionAuditLog
	log.Record(&ExecutionAuditEntry{EventType: "test"})

	entries, err := log.ListByEngagement("eng-1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if entries != nil {
		t.Fatal("expected nil from nil log")
	}
}

func TestExecutionAuditLog_ListByEngagement(t *testing.T) {
	store := &memExecAuditStore{}
	log := NewExecutionAuditLog(store, nil, nil)

	log.Record(&ExecutionAuditEntry{EngagementID: "eng-1", ExecutionID: "e1"})
	log.Record(&ExecutionAuditEntry{EngagementID: "eng-2", ExecutionID: "e2"})
	log.Record(&ExecutionAuditEntry{EngagementID: "eng-1", ExecutionID: "e3"})

	entries, err := log.ListByEngagement("eng-1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries for eng-1, got %d", len(entries))
	}
}

func TestExecutionAuditLog_ListByExecution(t *testing.T) {
	store := &memExecAuditStore{}
	log := NewExecutionAuditLog(store, nil, nil)

	log.Record(&ExecutionAuditEntry{ExecutionID: "exec-1", EventType: ExecEventToolExecution})
	log.Record(&ExecutionAuditEntry{ExecutionID: "exec-1", EventType: ExecEventCredentialIssue})
	log.Record(&ExecutionAuditEntry{ExecutionID: "exec-2", EventType: ExecEventToolExecution})

	entries, err := log.ListByExecution("exec-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries for exec-1, got %d", len(entries))
	}
}
