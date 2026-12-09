package adaptive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"veritysec/internal/config"
	"veritysec/internal/investigation"

	"go.uber.org/zap"
)

// newCompleterTestServer returns a test server that responds with a fixed chat completion body.
func newCompleterTestServer(t *testing.T, response string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(response))
	}))
}

func TestNewProviderCompleterNilOnMissingConfig(t *testing.T) {
	if NewProviderCompleter(nil, zap.NewNop()) != nil {
		t.Fatal("expected nil completer for nil config")
	}
	if NewProviderCompleter(&config.OpenAIConfig{}, zap.NewNop()) != nil {
		t.Fatal("expected nil completer for empty config")
	}
	if NewProviderCompleter(&config.OpenAIConfig{APIKey: "k"}, zap.NewNop()) != nil {
		t.Fatal("expected nil completer when model is missing")
	}
	if NewProviderCompleter(&config.OpenAIConfig{Model: "m"}, zap.NewNop()) != nil {
		t.Fatal("expected nil completer when api key is missing")
	}
}

func TestProviderCompleterReturnsAssistantContent(t *testing.T) {
	body := `{"choices":[{"message":{"content":"the answer"}}]}`
	srv := newCompleterTestServer(t, body)
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "test-key", BaseURL: srv.URL, Model: "test-model"}
	c := NewProviderCompleter(cfg, zap.NewNop())
	if c == nil {
		t.Fatal("expected non-nil completer")
	}
	got, err := c.Complete(context.Background(), "system prompt", "user prompt")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "the answer" {
		t.Fatalf("got %q, want %q", got, "the answer")
	}
}

func TestProviderCompleterErrorOnEmptyChoices(t *testing.T) {
	srv := newCompleterTestServer(t, `{"choices":[]}`)
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "k", BaseURL: srv.URL, Model: "m"}
	c := NewProviderCompleter(cfg, zap.NewNop())
	_, err := c.Complete(context.Background(), "s", "u")
	if err == nil || !strings.Contains(err.Error(), "empty response") {
		t.Fatalf("expected empty response error, got %v", err)
	}
}

func TestNewControllerDeterministicWhenNoConfig(t *testing.T) {
	ctrl := NewController(nil, zap.NewNop())
	if ctrl == nil {
		t.Fatal("expected non-nil controller")
	}
	if _, ok := ctrl.Evaluator.(DeterministicEvaluator); !ok {
		t.Fatalf("expected DeterministicEvaluator, got %T", ctrl.Evaluator)
	}
	if ctrl.Planner != nil {
		t.Fatalf("expected nil planner for no-config controller, got %T", ctrl.Planner)
	}
	if _, ok := ctrl.Governor.(DeterministicGovernor); !ok {
		t.Fatalf("expected DeterministicGovernor, got %T", ctrl.Governor)
	}
}

func TestNewControllerModelEvaluatorWhenConfigPresent(t *testing.T) {
	body := `{"choices":[{"message":{"content":"{\"progress\":\"moderate\",\"information_gain\":\"moderate\",\"repeated_actions\":false,\"recommended_action\":\"continue\",\"reason\":\"ok\"}"}}]}`
	srv := newCompleterTestServer(t, body)
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "k", BaseURL: srv.URL, Model: "m"}
	ctrl := NewController(cfg, zap.NewNop())
	if _, ok := ctrl.Evaluator.(ModelProgressEvaluator); !ok {
		t.Fatalf("expected ModelProgressEvaluator, got %T", ctrl.Evaluator)
	}
	if _, ok := ctrl.Planner.(ModelPlanner); !ok {
		t.Fatalf("expected ModelPlanner, got %T", ctrl.Planner)
	}
	// Evaluator must call the model and return a valid assessment.
	state := &investigation.State{
		InvestigationID: "inv-1",
		Checks:          []investigation.Check{{ID: "A", Question: "q", Required: true, Status: investigation.CheckPending}},
	}
	a, err := ctrl.Evaluator.EvaluateProgress(context.Background(), state)
	if err != nil {
		t.Fatalf("evaluator error: %v", err)
	}
	if a.RecommendedAction != "continue" {
		t.Fatalf("got recommended_action=%q, want continue", a.RecommendedAction)
	}
}

func TestNewControllerPlannerCallsModel(t *testing.T) {
	planJSON := `{"reason":"replan needed","steps":[{"id":"s1","title":"Scan ports","tool":"nmap","priority":1}]}`
	body := `{"choices":[{"message":{"content":"` + jsonEscape(planJSON) + `"}}]}`
	srv := newCompleterTestServer(t, body)
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "k", BaseURL: srv.URL, Model: "m"}
	ctrl := NewController(cfg, zap.NewNop())
	state := &investigation.State{InvestigationID: "inv-2", Objective: "find open ports"}
	plan, err := ctrl.Planner.GeneratePlan(context.Background(), state)
	if err != nil {
		t.Fatalf("planner error: %v", err)
	}
	if len(plan.Steps) != 1 || plan.Steps[0].ID != "s1" {
		t.Fatalf("unexpected plan: %+v", plan)
	}
}

func TestDefaultControllerFallsBackToHumanWhenPlannerMissing(t *testing.T) {
	// A DeterministicEvaluator that recommends "replan" should fall back to request_human
	// when no Planner is configured.
	ctrl := NewController(nil, zap.NewNop())
	// Force the stall condition: 3 repeated actions with no evidence.
	state := &investigation.State{
		InvestigationID: "inv-3",
		Usage:           investigation.ResourceUsage{TokenBudget: 10000, TokensUsed: 100},
		Actions: []investigation.ActionRecord{
			{ID: "a1", Name: "nmap", ArgsHash: "h1", Outcome: "failed"},
			{ID: "a2", Name: "nmap", ArgsHash: "h1", Outcome: "failed"},
			{ID: "a3", Name: "nmap", ArgsHash: "h1", Outcome: "failed"},
		},
	}
	d, err := ctrl.Next(context.Background(), state)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Deterministic evaluator recommends replan → no Planner → request_human.
	if d.Action != "request_human" {
		t.Fatalf("expected request_human fallback, got %q (%s)", d.Action, d.Reason)
	}
}

func TestDeterministicGovernorBlocksOverBudget(t *testing.T) {
	g := DeterministicGovernor{}
	state := &investigation.State{
		Usage: investigation.ResourceUsage{TokenBudget: 100, TokensUsed: 90},
	}
	dec, err := g.Authorize(context.Background(), state, ProposedAction{EstimatedTokens: 20})
	if err != nil || dec.Allowed {
		t.Fatalf("expected blocked, got allowed=%v err=%v", dec.Allowed, err)
	}
	dec, err = g.Authorize(context.Background(), state, ProposedAction{EstimatedTokens: 5})
	if err != nil || !dec.Allowed {
		t.Fatalf("expected allowed within budget, got allowed=%v err=%v", dec.Allowed, err)
	}
}

func jsonEscape(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1]) // strip surrounding quotes
}
