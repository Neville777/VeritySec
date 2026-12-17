package agentfinalizer

import (
	"path/filepath"
	"testing"
	"time"

	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/multiagent"

	"go.uber.org/zap"
)

func newDecisionTestDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "finalizer.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func saveDecisionTestExecution(t *testing.T, db *database.DB, id, status string) {
	t.Helper()
	if err := db.SaveToolExecution(&mcp.ToolExecution{
		ID:        id,
		ToolName:  "test::tool",
		Arguments: map[string]interface{}{"input": id},
		Status:    status,
		StartTime: time.Now(),
	}); err != nil {
		t.Fatalf("SaveToolExecution(%s): %v", id, err)
	}
}

func TestDecideBlocksPendingToolExecutions(t *testing.T) {
	db := newDecisionTestDB(t)
	saveDecisionTestExecution(t, db, "run-queued", mcp.ToolExecutionStatusQueued)
	saveDecisionTestExecution(t, db, "run-running", mcp.ToolExecutionStatusRunning)
	saveDecisionTestExecution(t, db, "run-completed", mcp.ToolExecutionStatusCompleted)

	d := Decide(db, Input{
		Response:        "While tools have not all finished, this is just a candidate output.",
		MCPExecutionIDs: []string{"run-queued", "run-running", "run-completed"},
	})

	if d.Finalizable || d.Finalized {
		t.Fatalf("pending tools should not be finalizable: %+v", d)
	}
	if d.Status != StatusInProgress || d.CompletionReason != ReasonPendingTools {
		t.Fatalf("status/reason = %s/%s, want %s/%s", d.Status, d.CompletionReason, StatusInProgress, ReasonPendingTools)
	}
	if got, want := len(d.PendingExecutionIDs), 2; got != want {
		t.Fatalf("pending execution count = %d, want %d (%v)", got, want, d.PendingExecutionIDs)
	}
}

func TestDecideBlocksAwaitingHITLAndEmptyCandidate(t *testing.T) {
	hitl := Decide(nil, Input{Response: "Awaiting manual approval", AwaitingHITL: true})
	if hitl.Finalizable || hitl.Status != StatusAwaitingHITL || hitl.CompletionReason != ReasonAwaitingHITL {
		t.Fatalf("HITL decision mismatch: %+v", hitl)
	}

	empty := Decide(nil, Input{Response: "⚠️ Eino execution completed, but no assistant text output was captured."})
	if empty.Finalizable || empty.Status != StatusBlocked || empty.CompletionReason != ReasonEmptyResponse {
		t.Fatalf("empty candidate decision mismatch: %+v", empty)
	}
}

func TestDecideBlocksWhenExecutionEvidenceIsRequiredButMissing(t *testing.T) {
	d := Decide(nil, Input{
		Response:                 "Task processing complete.",
		RequireExecutionEvidence: true,
	})
	if d.Finalizable || d.Finalized {
		t.Fatalf("missing required execution evidence should not finalize: %+v", d)
	}
	if d.Status != StatusBlocked || d.CompletionReason != ReasonMissingEvidence {
		t.Fatalf("status/reason = %s/%s, want %s/%s", d.Status, d.CompletionReason, StatusBlocked, ReasonMissingEvidence)
	}
	if d.EvidenceVerified {
		t.Fatalf("missing required execution evidence should be marked unverified: %+v", d)
	}
	if len(d.MissingChecks) == 0 {
		t.Fatalf("missing checks should explain the evidence gap: %+v", d)
	}
}

func TestDecideBlocksWhenOnlyFailedEvidenceIsRecorded(t *testing.T) {
	db := newDecisionTestDB(t)
	saveDecisionTestExecution(t, db, "run-failed", mcp.ToolExecutionStatusFailed)
	saveDecisionTestExecution(t, db, "run-cancelled", mcp.ToolExecutionStatusCancelled)

	d := Decide(db, Input{
		Response:                 "Task processing complete.",
		MCPExecutionIDs:          []string{"run-failed", "run-cancelled"},
		RequireExecutionEvidence: true,
	})

	if d.Finalizable || d.Finalized {
		t.Fatalf("failed evidence should not satisfy required execution evidence: %+v", d)
	}
	if d.Status != StatusBlocked || d.CompletionReason != ReasonMissingEvidence {
		t.Fatalf("status/reason = %s/%s, want %s/%s", d.Status, d.CompletionReason, StatusBlocked, ReasonMissingEvidence)
	}
}

func TestDecideFinalizesCompletedEvidence(t *testing.T) {
	db := newDecisionTestDB(t)
	saveDecisionTestExecution(t, db, "run-ok", mcp.ToolExecutionStatusCompleted)

	d := Decide(db, Input{
		Response:                 "Task processing complete, see tool execution records.",
		MCPExecutionIDs:          []string{"run-ok"},
		RequireExecutionEvidence: true,
	})

	if !d.Finalizable || !d.Finalized || d.Status != StatusCompleted {
		t.Fatalf("completed execution should finalize: %+v", d)
	}
	if !d.EvidenceVerified || len(d.EvidenceRefs) != 1 {
		t.Fatalf("evidence refs mismatch: %+v", d)
	}
}

func TestDecideAllowsInformationalAnswerWhenExecutionEvidenceIsNotRequired(t *testing.T) {
	d := Decide(nil, Input{Response: "This is a conceptual explanation, no tool execution needed."})
	if !d.Finalizable || !d.Finalized || d.Status != StatusCompleted {
		t.Fatalf("informational response should finalize when execution evidence is not required: %+v", d)
	}
}

func TestFromRunResultDoesNotReusePreviousFinalizationStatusAsRunStatus(t *testing.T) {
	db := newDecisionTestDB(t)
	saveDecisionTestExecution(t, db, "run-slow", mcp.ToolExecutionStatusRunning)
	result := &multiagent.RunResult{
		Response:        "Tools triggered, summarizing directly per user request.",
		MCPExecutionIDs: []string{"run-slow"},
	}

	first := FromRunResult(db, result, Input{})
	if first.Finalizable || first.CompletionReason != ReasonPendingTools || result.Status != StatusInProgress {
		t.Fatalf("first decision should mark pending and write metadata: decision=%+v result=%+v", first, result)
	}

	saveDecisionTestExecution(t, db, "run-slow", mcp.ToolExecutionStatusCancelled)
	second := FromRunResult(db, result, Input{})
	if !second.Finalizable || !second.Finalized || second.Status != StatusCompleted {
		t.Fatalf("second decision should ignore previous result status after pending cleanup: decision=%+v result=%+v", second, result)
	}
}

func TestDecideRefusalIsTerminalAndNeverVerified(t *testing.T) {
	d := Decide(nil, Input{
		Response: "refusal notice text", Refusal: NewRefusal("cyber", "blocked"), MCPExecutionIDs: []string{"e1"},
		RequireExecutionEvidence: false,
	})
	if d.Status != StatusRefused || d.CompletionReason != ReasonProviderPolicyRefusal {
		t.Fatalf("status/reason = %q/%q", d.Status, d.CompletionReason)
	}
	if d.Finalized || d.Finalizable || d.EvidenceVerified {
		t.Fatalf("a refusal must never be finalized or verified: %+v", d)
	}
	if d.CompletionStatus() != CompletionRefused {
		t.Fatalf("completionStatus = %q", d.CompletionStatus())
	}
	if d.Refusal == nil || d.Refusal.Reason != "provider_policy_refusal" || *d.Refusal.Category != "cyber" || *d.Refusal.Explanation != "blocked" {
		t.Fatalf("refusal = %+v", d.Refusal)
	}
	p := ResponsePayload(d, nil)
	if p["completionStatus"] != CompletionRefused || p["refusal"] == nil || p["finalized"] != false || p["evidenceVerified"] != false {
		t.Fatalf("payload = %+v", p)
	}
}

func TestDecideInfrastructureUnavailableIsTerminalAndNeverFinalizes(t *testing.T) {
	d := Decide(nil, Input{
		Response: "Run stopped — tool infrastructure is unavailable.",
		Status:   StatusInfrastructureUnavailable,
	})
	if d.Status != StatusInfrastructureUnavailable || d.CompletionReason != ReasonInfrastructureUnavailable {
		t.Fatalf("status/reason = %q/%q", d.Status, d.CompletionReason)
	}
	if d.Finalizable || d.Finalized || d.EvidenceVerified {
		t.Fatalf("infrastructure failure must be terminal and unverified: %+v", d)
	}
	if d.CompletionStatus() != CompletionFailed {
		t.Fatalf("completionStatus = %q, want %q", d.CompletionStatus(), CompletionFailed)
	}
	if d.FinalText == "" || len(d.MissingChecks) == 0 {
		t.Fatalf("expected explanation and missing check: %+v", d)
	}
}

func TestFromRunResultPreservesInfrastructureUnavailableStatus(t *testing.T) {
	result := &multiagent.RunResult{
		Response:         "Run stopped after 3 infrastructure failures.",
		Status:           multiagent.RunStatusInfrastructureUnavailable,
		CompletionReason: multiagent.RunStatusInfrastructureUnavailable,
	}
	d := FromRunResult(nil, result, Input{})
	if d.Status != StatusInfrastructureUnavailable || d.Finalizable || d.Finalized {
		t.Fatalf("decision = %+v, want terminal infrastructure_unavailable", d)
	}
	if result.Status != multiagent.RunStatusInfrastructureUnavailable {
		t.Fatalf("result.Status = %q, want infrastructure_unavailable", result.Status)
	}
}

func TestCompletionStatusMapping(t *testing.T) {
	cases := []struct {
		want string
		d    Decision
	}{
		{CompletionCompleted, Decision{Status: StatusCompleted, Finalizable: true}},
		{CompletionIncomplete, Decision{Status: StatusInProgress}},
		{CompletionFailed, Decision{Status: StatusFailed}},
		{CompletionFailed, Decision{Status: StatusInfrastructureUnavailable}},
		{CompletionCancelled, Decision{Status: StatusCancelled}},
	}
	for _, c := range cases {
		if got := c.d.CompletionStatus(); got != c.want {
			t.Errorf("%+v -> %q, want %q", c.d, got, c.want)
		}
	}
	if (Decision{Status: StatusBlocked}).CompletionStatus() != CompletionIncomplete {
		t.Error("blocked must be incomplete")
	}
}

func TestNewRefusalEmptyFieldsAreNull(t *testing.T) {
	r := NewRefusal("", "  ")
	if r.Category != nil || r.Explanation != nil {
		t.Fatalf("%+v", r)
	}
}
