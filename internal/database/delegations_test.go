package database

import (
	"path/filepath"
	"sync"
	"testing"

	"go.uber.org/zap"
)

func newDelegationFixture(t *testing.T) (*DB, *Delegation) {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "d.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	conv, err := db.CreateConversation("t", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	d := &Delegation{ConversationID: conv.ID, Objective: "x", Status: DelegationPendingApproval}
	if err := db.CreateDelegation(d); err != nil {
		t.Fatal(err)
	}
	return db, d
}

func TestDelegationTransitionsAreConditionalOnStateAndRunID(t *testing.T) {
	db, d := newDelegationFixture(t)
	if db.MarkDelegationRunning(d.ID, "r1") {
		t.Fatal("a delegation that is not approved must not start running")
	}
	if !db.SetDelegationApproval(d.ID, DelegationApproved, "a", map[string]string{"decision": "approve"}) {
		t.Fatal("approval not applied")
	}
	if !db.MarkDelegationRunning(d.ID, "r1") || db.MarkDelegationRunning(d.ID, "r2") {
		t.Fatal("exactly one run may start")
	}
	if db.FinishDelegationRun(d.ID, "other", DelegationFinish{Status: DelegationCompleted}) {
		t.Fatal("a different run id must not finish the row")
	}
	if db.FinishDelegation(d.ID, DelegationFinish{Status: DelegationDenied}) {
		t.Fatal("the pre-run finish must not touch a running row")
	}
	// Two concurrent completions of the same run: one wins.
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if db.FinishDelegationRun(d.ID, "r1", DelegationFinish{Status: DelegationCompleted, Tokens: 5}) {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("wins = %d", wins)
	}
	if db.CancelDelegation(d.ID, CancelReasonUser) {
		t.Fatal("cancel after completed must not apply")
	}
	if db.SetDelegationApproval(d.ID, DelegationApproved, "", nil) {
		t.Fatal("approval must not change a terminal row")
	}
	// The late result is recorded without touching the status.
	cost := 0.5
	if err := db.RecordLateDelegationResult(d.ID, "r1", 99, &cost, `{"x":1}`); err != nil {
		t.Fatal(err)
	}
	got, _ := db.GetDelegation(d.ID)
	if got.Status != DelegationCompleted || got.Tokens != 99 || got.LateResultJSON != `{"x":1}` || got.RunID != "r1" {
		t.Fatalf("row = %+v", got)
	}
}

func TestRecoverOrphanedDelegationsSetsRestartReason(t *testing.T) {
	db, d := newDelegationFixture(t)
	db.SetDelegationApproval(d.ID, DelegationApproved, "", nil)
	db.MarkDelegationRunning(d.ID, "r1")
	done := &Delegation{ConversationID: d.ConversationID, Status: DelegationPendingApproval}
	if err := db.CreateDelegation(done); err != nil {
		t.Fatal(err)
	}
	db.FinishDelegation(done.ID, DelegationFinish{Status: DelegationDenied, DenialCode: "x"})
	if n := db.RecoverOrphanedDelegations(); n != 1 {
		t.Fatalf("recovered = %d", n)
	}
	got, _ := db.GetDelegation(d.ID)
	if got.Status != DelegationCancelled || got.CancelReason != CancelReasonRestart || got.FinishedAt == nil {
		t.Fatalf("row = %+v", got)
	}
	if d2, _ := db.GetDelegation(done.ID); d2.Status != DelegationDenied || d2.CancelReason != "" {
		t.Fatalf("terminal row changed: %+v", d2)
	}
	if db.FinishDelegationRun(d.ID, "r1", DelegationFinish{Status: DelegationCompleted}) {
		t.Fatal("a completion with the pre-restart run id must not apply")
	}
}
