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

// Fresh investigation with a budget but no usage recorded yet — the full budget must be available.
func TestInvestigationBudgetConfigFullBudgetWhenNoUsage(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "budget-fresh.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.CreateInvestigation(
		&database.Investigation{ConversationID: "conv-fresh", CaseID: "case", Title: "t", BudgetTokens: 300},
		[]database.CheckSpec{{CheckID: "A", Question: "q", Required: true}},
	); err != nil {
		t.Fatal(err)
	}
	// No RecordInvestigationUsage call — zero tokens used.
	cfg := &config.Config{}
	cfg.Agent.RunTokenBudget = 1000
	got := investigationBudgetConfig(cfg, db, "conv-fresh")
	if got.Agent.RunTokenBudget != 300 {
		t.Fatalf("fresh investigation budget = %d, want 300", got.Agent.RunTokenBudget)
	}
}

// Investigation budget of zero means no cap: the agent config is returned unchanged.
func TestInvestigationBudgetConfigPassthroughWhenNoBudget(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "budget-zero.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// BudgetTokens == 0 means unlimited.
	if _, err := db.CreateInvestigation(
		&database.Investigation{ConversationID: "conv-zero", CaseID: "case", Title: "t", BudgetTokens: 0},
		[]database.CheckSpec{{CheckID: "A", Question: "q", Required: true}},
	); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Agent.RunTokenBudget = 1000
	got := investigationBudgetConfig(cfg, db, "conv-zero")
	if got.Agent.RunTokenBudget != 1000 {
		t.Fatalf("zero-budget investigation changed run budget to %d, want 1000", got.Agent.RunTokenBudget)
	}
}
