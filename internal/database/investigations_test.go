package database

import "testing"

func TestInvestigationControllerRequiresTerminalChecks(t *testing.T) {
	db := newTestDB(t)
	inv, err := db.CreateInvestigation(&Investigation{
		ConversationID: "conv", CaseID: "case", Title: "checklist", BudgetTokens: 500000,
	}, []CheckSpec{
		{CheckID: "A", Question: "check A", Required: true},
		{CheckID: "B", Question: "check B", Required: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetInvestigationCheck(inv.ID, "A", CheckStatusPass, "exec-1 artifact-1", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetInvestigationCheck(inv.ID, "B", CheckStatusPass, "exec-2 artifact-2", ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.FinalizeInvestigation(inv.ID, "completed"); got.Status != InvestigationStatusAnswered {
		t.Fatalf("all pass should answer: %s (%s)", got.Status, got.Evaluation)
	}
	pending, err := db.CreateInvestigation(&Investigation{ConversationID: "conv2", CaseID: "case2", Title: "pending"}, []CheckSpec{{CheckID: "A", Question: "q", Required: true}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := db.FinalizeInvestigation(pending.ID, "completed"); err != nil || got.Status != InvestigationStatusIncomplete {
		t.Fatalf("pending finalization = %+v err=%v", got, err)
	}
}

func TestInvestigationControllerStatusRules(t *testing.T) {
	cases := []struct {
		name      string
		status    string
		evidence  string
		runStatus string
		want      string
	}{
		{"pass without evidence", CheckStatusPass, "", "completed", InvestigationStatusNeedsReview},
		{"fail", CheckStatusFail, "reproduced", "completed", InvestigationStatusFailed},
		{"inconclusive", CheckStatusInconclusive, "ambiguous", "completed", InvestigationStatusNeedsReview},
		{"not tested", CheckStatusNotTested, "", "completed", InvestigationStatusIncomplete},
		{"budget stopped", CheckStatusPass, "exec-1", "token_budget_exhausted", InvestigationStatusNeedsReview},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newTestDB(t)
			inv, err := db.CreateInvestigation(&Investigation{ConversationID: "conv", CaseID: "case", Title: "checklist"}, []CheckSpec{{CheckID: "A", Question: "q", Required: true}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.SetInvestigationCheck(inv.ID, "A", tc.status, tc.evidence, ""); err != nil {
				t.Fatal(err)
			}
			got, err := db.FinalizeInvestigation(inv.ID, tc.runStatus)
			if err != nil || got.Status != tc.want {
				t.Fatalf("status = %v err=%v want %s", got, err, tc.want)
			}
		})
	}
}

func TestActiveInvestigationByConversation(t *testing.T) {
	db := newTestDB(t)
	inv, err := db.CreateInvestigation(&Investigation{ConversationID: "c1", CaseID: "case", Title: "t"}, []CheckSpec{{CheckID: "A", Question: "q", Required: true}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.ActiveInvestigationForConversation("c1")
	if err != nil || got == nil || got.ID != inv.ID {
		t.Fatalf("active = %+v err=%v", got, err)
	}
	if _, err := db.SetInvestigationCheck(inv.ID, "A", CheckStatusPass, "e", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.FinalizeInvestigation(inv.ID, "completed"); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.ActiveInvestigationForConversation("c1"); got != nil {
		t.Fatalf("terminal investigation still active: %+v", got)
	}
}
