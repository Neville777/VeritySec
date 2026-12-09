package database

import (
	"testing"
	"time"
)

func TestExecutionProgressLifecycle(t *testing.T) {
	db := newTestDB(t)

	execID := "exec-progress-test-1"
	seedExecution(t, db, execID)

	// Initially not found.
	_, err := db.GetExecutionProgress(execID)
	if err != ErrExecutionProgressNotFound {
		t.Fatalf("expected ErrExecutionProgressNotFound, got %v", err)
	}

	// Not blocked when no record.
	if db.IsExecutionEvidenceBlocked(execID) {
		t.Fatal("should not be blocked without a record")
	}

	// Upsert as available.
	if err := db.UpsertExecutionProgress(execID, EvidenceStateAvailable, ""); err != nil {
		t.Fatalf("upsert available: %v", err)
	}
	p, err := db.GetExecutionProgress(execID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if p.EvidenceState != EvidenceStateAvailable {
		t.Fatalf("state = %q, want available", p.EvidenceState)
	}
	if p.RecoveryAttempts != 0 {
		t.Fatalf("recovery_attempts = %d, want 0", p.RecoveryAttempts)
	}

	// Transition to retrieval_failed.
	if err := db.UpsertExecutionProgress(execID, EvidenceStateRetrievalFailed, "disk full"); err != nil {
		t.Fatalf("upsert retrieval_failed: %v", err)
	}
	p, _ = db.GetExecutionProgress(execID)
	if p.EvidenceState != EvidenceStateRetrievalFailed {
		t.Fatalf("state = %q, want retrieval_failed", p.EvidenceState)
	}
	if p.BlockedReason != "disk full" {
		t.Fatalf("blocked_reason = %q, want 'disk full'", p.BlockedReason)
	}
}

func TestExecutionProgressRecoveryBound(t *testing.T) {
	db := newTestDB(t)

	execID := "exec-recovery-bound-1"
	seedExecution(t, db, execID)

	// Seed the row.
	if err := db.UpsertExecutionProgress(execID, EvidenceStateRetrievalFailed, "initial failure"); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Recovery attempts up to the max.
	for i := 1; i <= MaxEvidenceRecoveryAttempts; i++ {
		attempts, exceeded, err := db.RecordRecoveryAttempt(execID)
		if err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if attempts != i {
			t.Fatalf("attempt %d: got count %d", i, attempts)
		}
		if i < MaxEvidenceRecoveryAttempts && exceeded {
			t.Fatalf("attempt %d: should not be exceeded yet", i)
		}
		if i == MaxEvidenceRecoveryAttempts && !exceeded {
			t.Fatal("should be exceeded at max")
		}
	}

	// Now blocked.
	if !db.IsExecutionEvidenceBlocked(execID) {
		t.Fatal("should be blocked after max recovery attempts")
	}

	// Marking as available unblocks.
	if err := db.UpsertExecutionProgress(execID, EvidenceStateAvailable, ""); err != nil {
		t.Fatalf("recover: %v", err)
	}
	if db.IsExecutionEvidenceBlocked(execID) {
		t.Fatal("should not be blocked once evidence is available")
	}
}

func seedExecution(t *testing.T, db *DB, id string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time) VALUES (?, 'nmap', '{}', 'completed', ?)`, id, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func TestExecutionProgressListBlocked(t *testing.T) {
	db := newTestDB(t)

	// Create an engagement, conversation, and execution for the join.
	engID := createTestEngagement(t, db)
	convID := "conv-blocked-test"
	if _, err := db.Exec(`INSERT INTO conversations (id, title, engagement_id, created_at, updated_at) VALUES (?, 'test', ?, ?, ?)`,
		convID, engID.ID, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	execID := "exec-blocked-list-1"
	db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES (?, 'nmap', '{}', 'completed', ?, ?, ?)`,
		execID, time.Now(), convID, time.Now())

	// Seed as retrieval_failed and exhaust recovery.
	db.UpsertExecutionProgress(execID, EvidenceStateRetrievalFailed, "gone")
	for i := 0; i < MaxEvidenceRecoveryAttempts; i++ {
		db.RecordRecoveryAttempt(execID)
	}

	blocked, err := db.ListBlockedExecutions(engID.ID, 10)
	if err != nil {
		t.Fatalf("list blocked: %v", err)
	}
	if len(blocked) != 1 {
		t.Fatalf("expected 1 blocked, got %d", len(blocked))
	}
	if blocked[0].ExecutionID != execID {
		t.Fatalf("wrong exec id: %s", blocked[0].ExecutionID)
	}
}
