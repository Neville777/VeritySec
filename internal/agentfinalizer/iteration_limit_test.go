package agentfinalizer

import (
	"testing"

	"veritysec/internal/multiagent"
)

func TestIterationLimitDecisionDeliversPartialReportAsIncomplete(t *testing.T) {
	result := &multiagent.RunResult{
		Status:           multiagent.RunStatusIterationLimitReached,
		CompletionReason: multiagent.RunStatusIterationLimitReached,
		Response:         "## Status Report\n\n### Completed\n- partial evidence",
	}
	decision := FromRunResult(nil, result, Input{})
	if !decision.Finalizable || !decision.Finalized {
		t.Fatalf("decision should deliver the partial report: %+v", decision)
	}
	if decision.CompletionStatus() != CompletionIncomplete {
		t.Fatalf("completion status = %q, want %q", decision.CompletionStatus(), CompletionIncomplete)
	}
	if decision.Status != StatusIterationLimitReached || decision.CompletionReason != ReasonIterationLimitReached {
		t.Fatalf("status/reason = %q/%q", decision.Status, decision.CompletionReason)
	}
}
