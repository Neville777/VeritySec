package multiagent

import (
	"path/filepath"
	"testing"

	"veritysec/internal/config"
	"veritysec/internal/database"

	"go.uber.org/zap"
)

func TestInvestigationBudgetConfigUsesRemainingAcrossContinuations(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "budget.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.CreateInvestigation(&database.Investigation{ConversationID: "conv", CaseID: "case", Title: "t", BudgetTokens: 500}, []database.CheckSpec{{CheckID: "A", Question: "q", Required: true}}); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordInvestigationUsage("conv", 380, 50, 40, 480, 0.1); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Agent.RunTokenBudget = 1000
	got := investigationBudgetConfig(cfg, db, "conv")
	if got.Agent.RunTokenBudget != 20 {
		t.Fatalf("remaining budget = %d, want 20", got.Agent.RunTokenBudget)
	}
	if got.Agent.RunTokenWarningBudget != 14 || got.Agent.RunTokenPauseBudget != 16 {
		t.Fatalf("warning/pause = %d/%d", got.Agent.RunTokenWarningBudget, got.Agent.RunTokenPauseBudget)
	}
	plain := investigationBudgetConfig(cfg, db, "other-conv")
	if plain.Agent.RunTokenBudget != 1000 {
		t.Fatalf("unrelated conversation budget = %d", plain.Agent.RunTokenBudget)
	}
}
