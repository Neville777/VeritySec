package multiagent

import (
	"context"
	"path/filepath"
	"testing"

	"veritysec/internal/config"
	"veritysec/internal/database"

	"go.uber.org/zap"
)

func TestEnvironmentBudgetCapsRunTokens(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "env-budget.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conv, err := db.CreateConversation("budget chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Agent.RunTokenBudget = 1000000
	cfg.Agent.RunTokenWarningBudget = 600000
	cfg.Agent.RunTokenPauseBudget = 800000

	if _, got, commit, err := environmentBudgetConfig(context.Background(), cfg, db, conv.ID); err != nil || got.Agent.RunTokenBudget != 1000000 {
		if err != nil {
			t.Fatal(err)
		}
		_ = commit
		t.Fatalf("zero environment budget must inherit: %+v", got.Agent)
	}
	if _, err := db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{
		EnvironmentID: env.ID, RunTokenBudget: 12345, ApprovalMode: database.EnvironmentApprovalAuto,
	}, "", -1); err != nil {
		t.Fatal(err)
	}
	_, got, _, err := environmentBudgetConfig(context.Background(), cfg, db, conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Agent.RunTokenBudget != 12345 || got.Agent.RunTokenWarningBudget != 7407 || got.Agent.RunTokenPauseBudget != 9876 {
		t.Fatalf("environment budget not applied: %+v", got.Agent)
	}
	if cfg.Agent.RunTokenBudget != 1000000 {
		t.Fatal("base config must not be mutated")
	}

	cfg.Agent.RunTokenBudget = 5000
	if _, got, _, err := environmentBudgetConfig(context.Background(), cfg, db, conv.ID); err != nil {
		t.Fatal(err)
	} else if got.Agent.RunTokenBudget != 5000 {
		t.Fatalf("environment must not raise a lower application budget: %+v", got.Agent)
	}
}

func TestEnvironmentTokenPoolReservedAtRunStartAndReconciled(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "env-pool.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conv, err := db.CreateConversation("pool chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{
		EnvironmentID: env.ID, RunTokenBudget: 50000, BudgetTokensTotal: 80000,
	}, "", -1); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Agent.RunTokenBudget = 100000
	_, got, commit, err := environmentBudgetConfig(context.Background(), cfg, db, conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Agent.RunTokenBudget != 50000 {
		t.Fatalf("run budget = %d, want 50000", got.Agent.RunTokenBudget)
	}
	if snap := db.EnvironmentBudget(env.ID); snap.Reserved != 50000 || snap.Available() != 30000 {
		t.Fatalf("reservation not held at run start: %+v", snap)
	}
	commit(20000)
	if snap := db.EnvironmentBudget(env.ID); snap.Used != 20000 || snap.Reserved != 0 || snap.Available() != 60000 {
		t.Fatalf("commit did not reconcile: %+v", snap)
	}
	commit(99999) // idempotent
	if snap := db.EnvironmentBudget(env.ID); snap.Used != 20000 {
		t.Fatalf("double commit changed usage: %+v", snap)
	}
}
