package adaptive

import (
	"context"
	"testing"
	"time"

	"veritysec/internal/investigation"
)

func TestControllerConcludesOnTerminalChecklist(t *testing.T) {
	c := &DefaultController{}
	state := &investigation.State{Checks: []investigation.Check{{ID: "A", Required: true, Status: investigation.CheckPass}}}
	d, err := c.Next(context.Background(), state)
	if err != nil || d.Action != "conclude" {
		t.Fatalf("decision = %+v err=%v", d, err)
	}
}

func TestControllerConcludesOnBudgetExhaustion(t *testing.T) {
	c := &DefaultController{Evaluator: DeterministicEvaluator{}}
	state := &investigation.State{Usage: investigation.ResourceUsage{TokensUsed: 500, TokenBudget: 500}}
	d, err := c.Next(context.Background(), state)
	if err != nil || d.Action != "conclude" {
		t.Fatalf("decision = %+v err=%v", d, err)
	}
}

func TestControllerReplansOnRepeatedActions(t *testing.T) {
	now := time.Now()
	state := &investigation.State{
		Usage: investigation.ResourceUsage{TokensUsed: 100, TokenBudget: 500},
		Actions: []investigation.ActionRecord{
			{Name: "nmap", ArgsHash: "same", Outcome: "ok", CreatedAt: now},
			{Name: "nmap", ArgsHash: "same", Outcome: "ok", CreatedAt: now},
			{Name: "nmap", ArgsHash: "same", Outcome: "ok", CreatedAt: now},
		},
	}
	c := &DefaultController{Evaluator: DeterministicEvaluator{}, Planner: staticPlanner{}}
	d, err := c.Next(context.Background(), state)
	if err != nil || d.Action != "replan" || d.Plan == nil {
		t.Fatalf("decision = %+v err=%v", d, err)
	}
}

func TestGovernorEnforcesBudget(t *testing.T) {
	g := DeterministicGovernor{}
	state := &investigation.State{Usage: investigation.ResourceUsage{TokensUsed: 400, TokenBudget: 500}}
	if d, _ := g.Authorize(context.Background(), state, ProposedAction{EstimatedTokens: 50}); !d.Allowed {
		t.Fatalf("expected allowed: %+v", d)
	}
	if d, _ := g.Authorize(context.Background(), state, ProposedAction{EstimatedTokens: 200}); d.Allowed {
		t.Fatalf("expected refused: %+v", d)
	}
}

type staticPlanner struct{}

func (staticPlanner) GeneratePlan(context.Context, *investigation.State) (*investigation.Plan, error) {
	return &investigation.Plan{ID: "plan", Steps: []investigation.PlanStep{{ID: "1", Title: "try another approach"}}}, nil
}
