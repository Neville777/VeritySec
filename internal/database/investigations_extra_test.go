package database

import "testing"

func TestInvestigationEventsObjectivesAndBudget(t *testing.T) {
	db := newTestDB(t)
	inv, err := db.CreateInvestigation(&Investigation{ConversationID: "conv-events", CaseID: "case", Title: "t", BudgetTokens: 500}, []CheckSpec{{CheckID: "A", Question: "q", Required: true}})
	if err != nil {
		t.Fatal(err)
	}
	events, err := db.ListInvestigationEvents(inv.ID)
	if err != nil || len(events) != 1 || events[0].Type != "InvestigationCreated" {
		t.Fatalf("events = %+v err=%v", events, err)
	}
	if err := db.RecordInvestigationUsage("conv-events", 100, 20, 10, 120, 0.01); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordInvestigationUsage("conv-events", 50, 10, 5, 60, 0.02); err != nil {
		t.Fatal(err)
	}
	budget, used, ok := db.InvestigationRemainingBudget("conv-events")
	if !ok || budget != 500 || used != 180 {
		t.Fatalf("budget=%d used=%d ok=%v", budget, used, ok)
	}
	obj, err := db.AddInvestigationObjective(&InvestigationObjective{InvestigationID: inv.ID, Title: "branch", Question: "should we?", Priority: 5})
	if err != nil || obj.Status != "proposed" {
		t.Fatalf("objective = %+v err=%v", obj, err)
	}
	list, err := db.ListInvestigationObjectives(inv.ID)
	if err != nil || len(list) != 1 || list[0].Title != "branch" {
		t.Fatalf("objectives = %+v err=%v", list, err)
	}
}

func TestCompletionRequestedWhenAllRequiredChecksTerminal(t *testing.T) {
	db := newTestDB(t)
	inv, err := db.CreateInvestigation(&Investigation{ConversationID: "conv-complete", CaseID: "case", Title: "t"}, []CheckSpec{
		{CheckID: "A", Question: "q1", Required: true},
		{CheckID: "B", Question: "q2", Required: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ready, _ := db.InvestigationReadyToComplete(inv.ID); ready {
		t.Fatal("pending required check should not be ready")
	}
	if _, err := db.SetInvestigationCheck(inv.ID, "A", CheckStatusPass, "exec-1", ""); err != nil {
		t.Fatal(err)
	}
	ready, err := db.InvestigationReadyToComplete(inv.ID)
	if err != nil || !ready {
		t.Fatalf("ready=%v err=%v", ready, err)
	}
	requested, err := db.InvestigationCompletionRequested(inv.ID)
	if err != nil || !requested {
		t.Fatalf("requested=%v err=%v", requested, err)
	}
}

func TestApproveObjectiveAddsRequiredCheckAndReopens(t *testing.T) {
	db := newTestDB(t)
	inv, err := db.CreateInvestigation(&Investigation{ConversationID: "conv-branch", CaseID: "case", Title: "t", BudgetTokens: 200000}, []CheckSpec{{CheckID: "A", Question: "q", Required: true}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetInvestigationCheck(inv.ID, "A", CheckStatusPass, "exec-1", ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.FinalizeInvestigation(inv.ID, "completed"); got.Status != InvestigationStatusAnswered {
		t.Fatalf("initial status = %s", got.Status)
	}
	obj, err := db.AddInvestigationObjective(&InvestigationObjective{InvestigationID: inv.ID, Title: "branch", Question: "new branch question"})
	if err != nil {
		t.Fatal(err)
	}
	approved, err := db.ApproveInvestigationObjective(inv.ID, obj.ID, 8, 50000)
	if err != nil || approved.Status != "approved" {
		t.Fatalf("approve = %+v err=%v", approved, err)
	}
	checks, _ := db.ListInvestigationChecks(inv.ID)
	if len(checks) != 2 || checks[1].Status != CheckStatusPending || !checks[1].Required {
		t.Fatalf("checks = %+v", checks)
	}
	got, _ := db.GetInvestigation(inv.ID)
	if got.Status != InvestigationStatusRunning {
		t.Fatalf("investigation should reopen, got %s", got.Status)
	}
	requested, _ := db.InvestigationCompletionRequested(inv.ID)
	if requested {
		t.Fatal("completion request should be cleared for the new branch")
	}
}

func TestApproveObjectiveRespectsBudgetReserve(t *testing.T) {
	db := newTestDB(t)
	inv, err := db.CreateInvestigation(&Investigation{ConversationID: "conv-budget", CaseID: "case", Title: "t", BudgetTokens: 100000}, []CheckSpec{{CheckID: "A", Question: "q", Required: true}})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RecordInvestigationUsage("conv-budget", 60000, 0, 0, 60000, 0); err != nil {
		t.Fatal(err)
	}
	obj, err := db.AddInvestigationObjective(&InvestigationObjective{InvestigationID: inv.ID, Title: "branch", Question: "q"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApproveInvestigationObjective(inv.ID, obj.ID, 8, 50000); err == nil {
		t.Fatal("expected budget reserve refusal")
	}
}
