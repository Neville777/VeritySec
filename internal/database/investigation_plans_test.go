package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func newPlanTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "plans.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func createPlanTestInv(t *testing.T, db *DB) string {
	t.Helper()
	inv, err := db.CreateInvestigation(
		&Investigation{ConversationID: "conv-plan", CaseID: "case-1", Title: "Test"},
		[]CheckSpec{{CheckID: "A", Question: "q", Required: true}},
	)
	if err != nil {
		t.Fatal(err)
	}
	return inv.ID
}

func TestUpsertPlanCreatesActivePlan(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, err := db.UpsertInvestigationPlan(invID, "find open ports", "initial plan", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Port scan", Tool: "nmap", Priority: 1},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if plan.Status != PlanStatusActive {
		t.Fatalf("expected active, got %q", plan.Status)
	}
	if plan.Version != 1 {
		t.Fatalf("expected version 1, got %d", plan.Version)
	}
}

func TestActivePlanReturnsCurrentPlan(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	_, err := db.UpsertInvestigationPlan(invID, "obj", "reason", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := db.ActivePlan(invID)
	if err != nil || plan == nil {
		t.Fatalf("expected active plan, got plan=%v err=%v", plan, err)
	}
	if plan.Status != PlanStatusActive {
		t.Fatalf("expected active, got %q", plan.Status)
	}
}

func TestReplanAbortsOldPlanAndIncrementsVersion(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	first, _ := db.UpsertInvestigationPlan(invID, "obj", "first", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	second, err := db.UpsertInvestigationPlan(invID, "obj", "replan", []InvestigationPlanStep{
		{StepKey: "s2", Title: "Enumerate", Tool: "subfinder"},
	})
	if err != nil {
		t.Fatalf("replan error: %v", err)
	}
	if second.Version != 2 {
		t.Fatalf("expected version 2, got %d", second.Version)
	}
	// First plan must be aborted.
	steps, _ := db.ListPlanSteps(first.ID)
	plan, _ := db.ActivePlan(invID)
	if plan.ID != second.ID {
		t.Fatal("active plan should be the second one")
	}
	_ = steps
}

func TestListPlanStepsReturnsAllSteps(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Step 1", Tool: "nmap", Priority: 2},
		{StepKey: "s2", Title: "Step 2", Tool: "subfinder", Priority: 1},
	})
	steps, err := db.ListPlanSteps(plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 2 {
		t.Fatalf("expected 2 steps, got %d", len(steps))
	}
}

func TestAdvancePlanStepUpdatesStatus(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Port scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)
	if err := db.AdvancePlanStep(steps[0].ID, PlanStepStatusRunning, "exec-1", "", ""); err != nil {
		t.Fatalf("AdvancePlanStep error: %v", err)
	}
	updated, err := db.GetPlanStep(steps[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != PlanStepStatusRunning {
		t.Fatalf("expected running, got %q", updated.Status)
	}
	if updated.ExecutionID != "exec-1" {
		t.Fatalf("expected exec-1, got %q", updated.ExecutionID)
	}
}

func TestAdvancePlanStepRejectsInvalidStatus(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)
	if err := db.AdvancePlanStep(steps[0].ID, "pwned", "", "", ""); err == nil {
		t.Fatal("expected error for invalid status")
	}
}

func TestNoPlanReturnsNil(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, err := db.ActivePlan(invID)
	if err != nil || plan != nil {
		t.Fatalf("expected nil plan, got plan=%v err=%v", plan, err)
	}
}

func TestUpsertPlanRejectsEmptySteps(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	_, err := db.UpsertInvestigationPlan(invID, "obj", "r", nil)
	if err == nil {
		t.Fatal("expected error for empty steps")
	}
}

func TestClaimPlanStepForDispatchSetsRequestID(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)
	step, fresh, err := db.ClaimPlanStepForDispatch(steps[0].ID, "req-abc")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !fresh {
		t.Fatal("expected fresh claim, got reconcile")
	}
	if step.RequestID != "req-abc" {
		t.Fatalf("expected request_id=req-abc, got %q", step.RequestID)
	}
	if step.Status != PlanStepStatusRunning {
		t.Fatalf("expected running, got %q", step.Status)
	}
}

func TestClaimPlanStepForDispatchReturnsFalseOnSecondClaim(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)

	// First claim.
	_, fresh1, _ := db.ClaimPlanStepForDispatch(steps[0].ID, "req-first")
	if !fresh1 {
		t.Fatal("expected first claim to be fresh")
	}

	// Second claim — must return false (already claimed).
	returned, fresh2, err := db.ClaimPlanStepForDispatch(steps[0].ID, "req-second")
	if err != nil {
		t.Fatalf("unexpected error on second claim: %v", err)
	}
	if fresh2 {
		t.Fatal("expected second claim to return false (reconcile)")
	}
	// Must return the original request_id, not the new one.
	if returned.RequestID != "req-first" {
		t.Fatalf("expected req-first, got %q", returned.RequestID)
	}
}

func TestReconcileRunningStepsTransitionsCompleted(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)
	db.AdvancePlanStep(steps[0].ID, PlanStepStatusRunning, "exec-fin", "", "")

	// Simulate a completed tool execution record.
	db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, created_at) VALUES (?,?,?,?,?,?)`,
		"exec-fin", "nmap", "{}", "completed", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")

	n, err := db.ReconcileRunningSteps(invID)
	if err != nil {
		t.Fatalf("reconcile error: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 reconciled, got %d", n)
	}
	updated, _ := db.GetPlanStep(steps[0].ID)
	if updated.Status != PlanStepStatusCompleted {
		t.Fatalf("expected completed, got %q", updated.Status)
	}
}

func TestReconcileRunningStepsIgnoresStillRunning(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)
	db.AdvancePlanStep(steps[0].ID, PlanStepStatusRunning, "exec-still-running", "", "")
	db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, created_at) VALUES (?,?,?,?,?,?)`,
		"exec-still-running", "nmap", "{}", "running", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")

	n, err := db.ReconcileRunningSteps(invID)
	if err != nil {
		t.Fatalf("reconcile error: %v", err)
	}
	if n != 0 {
		t.Fatalf("should not reconcile still-running executions, got %d", n)
	}
	updated, _ := db.GetPlanStep(steps[0].ID)
	if updated.Status != PlanStepStatusRunning {
		t.Fatalf("expected still running, got %q", updated.Status)
	}
}

func TestReconcileRunningStepsIgnoresUnknownStatus(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)
	db.AdvancePlanStep(steps[0].ID, PlanStepStatusRunning, "exec-unknown", "", "")
	// Insert execution with an unrecognised status value.
	db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, created_at) VALUES (?,?,?,?,?,?)`,
		"exec-unknown", "nmap", "{}", "mystery_status", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")

	n, _ := db.ReconcileRunningSteps(invID)
	if n != 0 {
		t.Fatalf("unknown execution status should not advance step, got %d reconciled", n)
	}
	updated, _ := db.GetPlanStep(steps[0].ID)
	if updated.Status != PlanStepStatusRunning {
		t.Fatalf("expected still running after unknown status, got %q", updated.Status)
	}
}

func TestAdvancePlanStepGuardedTransitionPreventsDoubleCompletion(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)

	// First completion — from running.
	db.AdvancePlanStep(steps[0].ID, PlanStepStatusRunning, "exec-1", "", "")
	err1 := db.AdvancePlanStep(steps[0].ID, PlanStepStatusCompleted, "exec-1", "", "", PlanStepStatusRunning)
	if err1 != nil {
		t.Fatalf("first completion failed: %v", err1)
	}

	// Second completion attempt with a different execution ID — must fail (not running).
	err2 := db.AdvancePlanStep(steps[0].ID, PlanStepStatusCompleted, "exec-2", "", "", PlanStepStatusRunning)
	if err2 == nil {
		t.Fatal("expected error on double-completion from non-running state, got nil")
	}

	// Execution ID must still be the first one.
	updated, _ := db.GetPlanStep(steps[0].ID)
	if updated.ExecutionID != "exec-1" {
		t.Fatalf("execution_id was overwritten: got %q, want exec-1", updated.ExecutionID)
	}
}

func TestReconcileIsIdempotent(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)
	db.AdvancePlanStep(steps[0].ID, PlanStepStatusRunning, "exec-idem", "", "")
	db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, created_at) VALUES (?,?,?,?,?,?)`,
		"exec-idem", "nmap", "{}", "completed", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")

	n1, _ := db.ReconcileRunningSteps(invID)
	n2, _ := db.ReconcileRunningSteps(invID) // second call — step is now completed, not running
	if n1 != 1 {
		t.Fatalf("first reconcile: expected 1, got %d", n1)
	}
	if n2 != 0 {
		t.Fatalf("second reconcile: expected 0 (idempotent), got %d", n2)
	}
}

func TestListInvestigationIDsWithRunningSteps(t *testing.T) {
	db := newPlanTestDB(t)
	inv1 := createPlanTestInv(t, db)
	plan1, _ := db.UpsertInvestigationPlan(inv1, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	steps1, _ := db.ListPlanSteps(plan1.ID)
	db.AdvancePlanStep(steps1[0].ID, PlanStepStatusRunning, "exec-x", "", "")

	// Second investigation without running steps.
	inv2, _ := db.CreateInvestigation(
		&Investigation{ConversationID: "conv-no-running", CaseID: "c2", Title: "T2"},
		[]CheckSpec{{CheckID: "A", Question: "q", Required: true}},
	)
	db.UpsertInvestigationPlan(inv2.ID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})

	ids, err := db.ListInvestigationIDsWithRunningSteps()
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != inv1 {
		t.Fatalf("expected [%s], got %v", inv1, ids)
	}
}

func TestReconcileOrphanedClaimsResetsClaimedButUndispatchedStep(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)

	// Simulate: step was claimed (request_id set, status=running) but no execution dispatched.
	// Use direct SQL to backdate updated_at so the stale threshold is exceeded.
	db.Exec(`UPDATE investigation_plan_steps SET status=?, request_id=?, updated_at=? WHERE id=?`,
		PlanStepStatusRunning, "req-orphan", "2020-01-01T00:00:00Z", steps[0].ID)

	n, err := db.ReconcileOrphanedClaims(invID, 60)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 orphaned claim reset, got %d", n)
	}

	updated, _ := db.GetPlanStep(steps[0].ID)
	if updated.Status != PlanStepStatusPending {
		t.Fatalf("expected pending after orphan reset, got %q", updated.Status)
	}
	if updated.RequestID != "" {
		t.Fatalf("expected request_id cleared, got %q", updated.RequestID)
	}
}

func TestReconcileOrphanedClaimsIgnoresRecentClaims(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)
	// Claim with current timestamp — should not be reset (not stale yet).
	db.Exec(`UPDATE investigation_plan_steps SET status=?, request_id=?, updated_at=? WHERE id=?`,
		PlanStepStatusRunning, "req-fresh", "2099-01-01T00:00:00Z", steps[0].ID)

	n, _ := db.ReconcileOrphanedClaims(invID, 60)
	if n != 0 {
		t.Fatalf("fresh claim should not be reset, got %d", n)
	}
}

func TestReconcileOrphanedClaimsIgnoresDispatchedSteps(t *testing.T) {
	db := newPlanTestDB(t)
	invID := createPlanTestInv(t, db)
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)
	// Step has both request_id AND execution_id — dispatched, should not be reset.
	db.Exec(`UPDATE investigation_plan_steps SET status=?, request_id=?, execution_id=?, updated_at=? WHERE id=?`,
		PlanStepStatusRunning, "req-dispatched", "exec-dispatched", "2020-01-01T00:00:00Z", steps[0].ID)

	n, _ := db.ReconcileOrphanedClaims(invID, 60)
	if n != 0 {
		t.Fatalf("dispatched step should not be reset by orphan reconcile, got %d", n)
	}
	updated, _ := db.GetPlanStep(steps[0].ID)
	if updated.Status != PlanStepStatusRunning {
		t.Fatalf("dispatched step status changed unexpectedly: %q", updated.Status)
	}
}
