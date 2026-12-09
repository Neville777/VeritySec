package adaptive

import (
	"context"

	"veritysec/internal/investigation"
)

// DeterministicEvaluator uses measurable signals only. It detects repeated action signatures,
// budget exhaustion, unresolved questions and the absence of new evidence.
type DeterministicEvaluator struct{}

func (DeterministicEvaluator) EvaluateProgress(_ context.Context, state *investigation.State) (*investigation.ProgressAssessment, error) {
	if state == nil {
		return &investigation.ProgressAssessment{Progress: "stalled", RecommendedAction: "request_human", Reason: "no investigation state"}, nil
	}
	remaining := state.Usage.TokensRemaining()
	assessment := &investigation.ProgressAssessment{
		Progress:            "moderate",
		InformationGain:     "unknown",
		UnresolvedQuestions: len(state.Unresolved),
		TokensUsed:          state.Usage.TokensUsed,
		TokensRemaining:     remaining,
		RecommendedAction:   "continue",
	}
	recent := state.Actions
	if len(recent) >= 3 {
		last := recent[len(recent)-1]
		repeated := true
		for _, a := range recent[len(recent)-3:] {
			if a.Name != last.Name || a.ArgsHash != last.ArgsHash {
				repeated = false
				break
			}
		}
		assessment.RepeatedActions = repeated
	}
	for _, a := range state.Actions {
		if a.Outcome == "failed" {
			assessment.FailedActions++
		}
	}
	assessment.NewEvidence = len(state.Evidence)
	switch {
	case state.Usage.TokenBudget > 0 && remaining == 0:
		assessment.Progress, assessment.InformationGain, assessment.RecommendedAction = "low", "none", "conclude"
		assessment.Reason = "token budget exhausted"
	case assessment.RepeatedActions && assessment.NewEvidence == 0:
		assessment.Progress, assessment.InformationGain, assessment.RecommendedAction = "stalled", "minimal", "replan"
		assessment.Reason = "three consecutive actions produced no new evidence"
	case len(state.Unresolved) == 0 && len(state.Hypotheses) > 0 && allHypothesesResolved(state.Hypotheses):
		assessment.Progress, assessment.RecommendedAction = "high", "conclude"
		assessment.Reason = "all hypotheses have a terminal status"
	case assessment.FailedActions > 0 && assessment.NewEvidence == 0:
		assessment.Progress, assessment.RecommendedAction = "low", "replan"
		assessment.Reason = "tool actions failed without producing evidence"
	default:
		assessment.Reason = "investigation is still producing evidence or unresolved work"
	}
	return assessment, nil
}

func allHypothesesResolved(hs []investigation.Hypothesis) bool {
	for _, h := range hs {
		switch h.Status {
		case "supported", "refuted", "inconclusive", "promoted":
		default:
			return false
		}
	}
	return true
}

// DeterministicGovernor never lets the model grant itself resources or permissions.
type DeterministicGovernor struct{}

func (DeterministicGovernor) Authorize(_ context.Context, state *investigation.State, action ProposedAction) (*AuthorizationDecision, error) {
	if state == nil {
		return &AuthorizationDecision{Allowed: false, Reason: "no investigation state"}, nil
	}
	if state.Usage.TokenBudget > 0 && state.Usage.TokensUsed+action.EstimatedTokens > state.Usage.TokenBudget {
		return &AuthorizationDecision{Allowed: false, Reason: "action would exceed the investigation token budget"}, nil
	}
	return &AuthorizationDecision{Allowed: true, Reason: "within investigation budget"}, nil
}
