package multiagent

import (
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

	if got := environmentBudgetConfig(cfg, db, conv.ID); got.Agent.RunTokenBudget != 1000000 {
		t.Fatalf("zero environment budget must inherit: %+v", got.Agent)
	}
	if _, err := db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{
		EnvironmentID: env.ID, RunTokenBudget: 12345, ApprovalMode: database.EnvironmentApprovalAuto,
	}, "", -1); err != nil {
		t.Fatal(err)
	}
	got := environmentBudgetConfig(cfg, db, conv.ID)
	if got.Agent.RunTokenBudget != 12345 || got.Agent.RunTokenWarningBudget != 7407 || got.Agent.RunTokenPauseBudget != 9876 {
		t.Fatalf("environment budget not applied: %+v", got.Agent)
	}
	if cfg.Agent.RunTokenBudget != 1000000 {
		t.Fatal("base config must not be mutated")
	}

	cfg.Agent.RunTokenBudget = 5000
	if got := environmentBudgetConfig(cfg, db, conv.ID); got.Agent.RunTokenBudget != 5000 {
		t.Fatalf("environment must not raise a lower application budget: %+v", got.Agent)
	}
}
