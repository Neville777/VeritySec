// Package adaptive coordinates an evolving investigation. Agents decide how to explore; this
// package decides whether to continue, replan, request human help or conclude.
package adaptive

import (
	"context"
	"fmt"

	"veritysec/internal/investigation"
)

type ProposedAction struct {
	Name            string
	Agent           string
	Tool            string
	EstimatedTokens int
}

type AuthorizationDecision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

type Planner interface {
	GeneratePlan(ctx context.Context, state *investigation.State) (*investigation.Plan, error)
}

type ProgressEvaluator interface {
	EvaluateProgress(ctx context.Context, state *investigation.State) (*investigation.ProgressAssessment, error)
}

type ResourceGovernor interface {
	Authorize(ctx context.Context, state *investigation.State, action ProposedAction) (*AuthorizationDecision, error)
}

type Controller interface {
	Next(ctx context.Context, state *investigation.State) (*investigation.Decision, error)
}

// DefaultController is deterministic and platform-owned. An AI planner/evaluator can replace any
// component without changing the lifecycle.
type DefaultController struct {
	Planner   Planner
	Evaluator ProgressEvaluator
	Governor  ResourceGovernor
}

func (c *DefaultController) Next(ctx context.Context, state *investigation.State) (*investigation.Decision, error) {
	if state == nil {
		return nil, fmt.Errorf("state is required")
	}
	if state.AllRequiredChecksTerminal() {
		return &investigation.Decision{Action: "conclude", Reason: "all required checks are terminal"}, nil
	}
	if c.Evaluator == nil {
		return &investigation.Decision{Action: "continue", Reason: "no progress evaluator configured"}, nil
	}
	assessment, err := c.Evaluator.EvaluateProgress(ctx, state)
	if err != nil {
		return nil, err
	}
	if assessment.TokensRemaining <= 0 && state.Usage.TokenBudget > 0 {
		return &investigation.Decision{Action: "conclude", Reason: "investigation token budget exhausted"}, nil
	}
	switch assessment.RecommendedAction {
	case "conclude":
		return &investigation.Decision{Action: "conclude", Reason: assessment.Reason}, nil
	case "request_human":
		return &investigation.Decision{Action: "request_human", Reason: assessment.Reason}, nil
	case "replan":
		if c.Planner == nil {
			return &investigation.Decision{Action: "request_human", Reason: "replan needed but no planner is configured"}, nil
		}
		plan, err := c.Planner.GeneratePlan(ctx, state)
		if err != nil {
			return nil, err
		}
		return &investigation.Decision{Action: "replan", Plan: plan, Reason: assessment.Reason}, nil
	default:
		return &investigation.Decision{Action: "continue", Reason: assessment.Reason}, nil
	}
}
