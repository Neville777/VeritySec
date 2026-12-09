package adaptive

import (
	"context"
	"testing"

	"veritysec/internal/investigation"
)

type fakeCompleter struct{ reply string }

func (f fakeCompleter) Complete(context.Context, string, string) (string, error) { return f.reply, nil }

func TestModelProgressEvaluatorParsesStructuredAssessment(t *testing.T) {
	e := ModelProgressEvaluator{Model: fakeCompleter{reply: "```json\n{\"progress\":\"low\",\"information_gain\":\"minimal\",\"repeated_actions\":true,\"recommended_action\":\"replan\",\"reason\":\"no new evidence\"}\n```"}}
	a, err := e.EvaluateProgress(context.Background(), &investigation.State{Usage: investigation.ResourceUsage{TokensUsed: 10, TokenBudget: 100}})
	if err != nil || a.RecommendedAction != "replan" || a.TokensRemaining != 90 {
		t.Fatalf("assessment = %+v err=%v", a, err)
	}
}

func TestModelPlannerCapsSteps(t *testing.T) {
	p := ModelPlanner{Model: fakeCompleter{reply: `{"reason":"test","steps":[{"id":"1","title":"a"},{"id":"2","title":"b"},{"id":"3","title":"c"}]}`}, MaxSteps: 2}
	plan, err := p.GeneratePlan(context.Background(), &investigation.State{Objective: "x"})
	if err != nil || len(plan.Steps) != 2 {
		t.Fatalf("plan = %+v err=%v", plan, err)
	}
}
