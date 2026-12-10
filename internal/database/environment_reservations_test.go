package database

import (
	"path/filepath"
	"sync"
	"testing"

	"go.uber.org/zap"
)

func reservationFixture(t *testing.T, total, maxConcurrent int) (*DB, string) {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "env-reservations.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	conv, err := db.CreateConversation("reservation chat", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateEnvironmentPolicy(&EnvironmentPolicy{
		EnvironmentID: env.ID, BudgetTokensTotal: total, MaxConcurrentExecutions: maxConcurrent,
	}, "admin", -1); err != nil {
		t.Fatal(err)
	}
	return db, env.ID
}

func TestConcurrentTokenReservationsCannotExceedPool(t *testing.T) {
	db, envID := reservationFixture(t, 10000, 0)
	const workers = 8
	var wg sync.WaitGroup
	granted := make([]int, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, amount, err := db.ReserveEnvironmentTokens(envID, "conv", "run", 3000)
			if err != nil && err != EnvironmentBudgetExhausted {
				t.Errorf("reserve: %v", err)
			}
			granted[i] = amount
		}(i)
	}
	wg.Wait()
	total := 0
	for _, g := range granted {
		total += g
	}
	if total > 10000 {
		t.Fatalf("reserved %d tokens from a 10000 pool", total)
	}
	if total < 6000 {
		t.Fatalf("reserved only %d; expected multiple grants", total)
	}
	if snap := db.EnvironmentBudget(envID); snap.Reserved > 10000 || snap.Available() != 10000-snap.Reserved {
		t.Fatalf("budget snapshot = %+v", snap)
	}
}

func TestConcurrentReservationsRespectConcurrencyLimit(t *testing.T) {
	db, envID := reservationFixture(t, 0, 2)
	const workers = 10
	var wg sync.WaitGroup
	ok := make([]bool, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			execID := "exec-" + string(rune('a'+i))
			err := db.ReserveEnvironmentConcurrency(envID, "conv", execID, 2)
			ok[i] = err == nil
			if err != nil && err != EnvironmentConcurrencyExceeded {
				t.Errorf("reserve concurrency: %v", err)
			}
		}(i)
	}
	wg.Wait()
	count := 0
	for _, v := range ok {
		if v {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("concurrency reservations = %d, want 2", count)
	}
	var winner string
	if err := db.QueryRow(`SELECT execution_id FROM environment_reservations WHERE environment_id=? AND kind='concurrency' AND status='active' LIMIT 1`, envID).Scan(&winner); err != nil {
		t.Fatal(err)
	}
	db.ReleaseEnvironmentReservationsForExecution(winner)
	if err := db.ReserveEnvironmentConcurrency(envID, "conv", "exec-late", 2); err != nil {
		t.Fatalf("slot should be free after release: %v", err)
	}
}

func TestTokenReservationCommitReconcilesActualUsage(t *testing.T) {
	db, envID := reservationFixture(t, 10000, 0)
	id, granted, err := db.ReserveEnvironmentTokens(envID, "conv", "run-1", 5000)
	if err != nil || granted != 5000 {
		t.Fatalf("reserve = %d, %v", granted, err)
	}
	db.CommitEnvironmentTokens(id, 1200)
	policy, err := db.GetEnvironmentPolicy(envID)
	if err != nil {
		t.Fatal(err)
	}
	if policy.BudgetUsed != 1200 {
		t.Fatalf("budget_used = %d, want 1200", policy.BudgetUsed)
	}
	if _, more, err := db.ReserveEnvironmentTokens(envID, "conv", "run-2", 10000); err != nil || more != 8800 {
		t.Fatalf("second reserve = %d, %v; want 8800", more, err)
	}
}

func TestReservationsSurviveDatabaseReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "env-reopen.db")
	db, err := NewDB(dir, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("reopen chat", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateEnvironmentPolicy(&EnvironmentPolicy{EnvironmentID: env.ID, BudgetTokensTotal: 9000, MaxConcurrentExecutions: 1}, "admin", -1); err != nil {
		t.Fatal(err)
	}
	if _, granted, err := db.ReserveEnvironmentTokens(env.ID, conv.ID, "run-1", 4000); err != nil || granted != 4000 {
		t.Fatalf("reserve tokens = %d, %v", granted, err)
	}
	if err := db.ReserveEnvironmentConcurrency(env.ID, conv.ID, "exec-persist", 1); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewDB(dir, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if snap := reopened.EnvironmentBudget(env.ID); snap.Reserved != 4000 || snap.Available() != 5000 {
		t.Fatalf("reservation lost across reopen: %+v", snap)
	}
	if err := reopened.ReserveEnvironmentConcurrency(env.ID, conv.ID, "exec-2", 1); err != EnvironmentConcurrencyExceeded {
		t.Fatalf("concurrency reservation lost across reopen: %v", err)
	}
	reopened.ReleaseEnvironmentReservationsForExecution("exec-persist")
	if err := reopened.ReserveEnvironmentConcurrency(env.ID, conv.ID, "exec-2", 1); err != nil {
		t.Fatalf("released slot should persist: %v", err)
	}
}
