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

func newFixTestServer(t *testing.T, response string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(response))
	}))
}

// --- Issue 5: compactStateJSON must not truncate mid-byte ---

func TestCompactStateJSONProducesValidJSON(t *testing.T) {
	// Build a large state whose JSON exceeds adaptivePromptMaxStateBytes.
	state := &investigation.State{
		InvestigationID: "inv-large",
		Objective:       strings.Repeat("x", 1000),
	}
	for i := 0; i < 200; i++ {
		state.Actions = append(state.Actions, investigation.ActionRecord{
			ID: strings.Repeat("a", 50), Name: "nmap", ArgsHash: "h1", Outcome: "success",
		})
	}
	got, err := compactStateJSON(state)
	if err != nil {
		t.Fatalf("compactStateJSON error: %v", err)
	}
	// Must be valid JSON.
	var check map[string]interface{}
	if jsonErr := unmarshalJSON([]byte(got), &check); jsonErr != nil {
		t.Fatalf("compactStateJSON produced invalid JSON: %v\noutput: %s", jsonErr, got[:min2(200, len(got))])
	}
}

func TestCompactStateJSONDropsActionsBeforeChecks(t *testing.T) {
	state := &investigation.State{
		InvestigationID: "inv-drop",
		Checks:          []investigation.Check{{ID: "A", Question: "is it open?", Required: true}},
	}
	for i := 0; i < 500; i++ {
		state.Actions = append(state.Actions, investigation.ActionRecord{Name: strings.Repeat("a", 100)})
	}
	got, err := compactStateJSON(state)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var out investigation.State
	if jsonErr := unmarshalJSON([]byte(got), &out); jsonErr != nil {
		t.Fatalf("invalid JSON after compaction: %v", jsonErr)
	}
	if len(out.Checks) == 0 {
		t.Fatal("checks were dropped during compaction — should have been preserved")
	}
}

// --- Issue 6: extractJSONObject handles markdown fences ---

func TestExtractJSONObjectStripsMarkdownFence(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"bare object", `{"a":1}`, `{"a":1}`},
		{"json fence", "```json\n{\"a\":1}\n```", `{"a":1}`},
		{"plain fence", "```\n{\"a\":1}\n```", `{"a":1}`},
		{"text before", "Here it is:\n{\"a\":1}", `{"a":1}`},
		{"text after", `{"a":1} done`, `{"a":1}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractJSONObject(tc.input)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// --- Issue 7: field validation on evaluator response ---

func TestModelProgressEvaluatorRejectsInvalidProgress(t *testing.T) {
	body := `{"choices":[{"message":{"content":"{\"progress\":\"pwned\",\"recommended_action\":\"continue\",\"reason\":\"ok\"}"}}]}`
	srv := newFixTestServer(t, body)
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "k", BaseURL: srv.URL, Model: "m"}
	e := ModelProgressEvaluator{Model: NewProviderCompleter(cfg, zap.NewNop())}
	_, err := e.EvaluateProgress(context.Background(), &investigation.State{InvestigationID: "x"})
	if err == nil || !strings.Contains(err.Error(), "invalid progress") {
		t.Fatalf("expected invalid progress error, got %v", err)
	}
}

func TestModelProgressEvaluatorSanitisesUnknownInformationGain(t *testing.T) {
	body := `{"choices":[{"message":{"content":"{\"progress\":\"moderate\",\"information_gain\":\"garbage\",\"recommended_action\":\"continue\",\"reason\":\"ok\"}"}}]}`
	srv := newFixTestServer(t, body)
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "k", BaseURL: srv.URL, Model: "m"}
	e := ModelProgressEvaluator{Model: NewProviderCompleter(cfg, zap.NewNop())}
	a, err := e.EvaluateProgress(context.Background(), &investigation.State{InvestigationID: "x"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if a.InformationGain != "unknown" {
		t.Fatalf("expected sanitised information_gain=unknown, got %q", a.InformationGain)
	}
}

// --- Issue 8: plan step validation ---

func TestModelPlannerFiltersPrivilegedTools(t *testing.T) {
	plan := `{"reason":"r","steps":[{"id":"s1","title":"Check progress","tool":"investigation_check","priority":1},{"id":"s2","title":"Scan ports","tool":"nmap","priority":2}]}`
	body := `{"choices":[{"message":{"content":` + jsonEscape2(plan) + `}}]}`
	srv := newFixTestServer(t, body)
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "k", BaseURL: srv.URL, Model: "m"}
	p := ModelPlanner{Model: NewProviderCompleter(cfg, zap.NewNop()), MaxSteps: 6}
	result, err := p.GeneratePlan(context.Background(), &investigation.State{InvestigationID: "x"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, s := range result.Steps {
		if s.Tool == "investigation_check" {
			t.Fatalf("privileged tool investigation_check was not filtered from plan")
		}
	}
}

func TestModelPlannerDropsDuplicateSteps(t *testing.T) {
	plan := `{"reason":"r","steps":[{"id":"s1","title":"Scan ports","tool":"nmap","priority":1},{"id":"s2","title":"Scan ports","tool":"nmap","priority":2}]}`
	body := `{"choices":[{"message":{"content":` + jsonEscape2(plan) + `}}]}`
	srv := newFixTestServer(t, body)
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "k", BaseURL: srv.URL, Model: "m"}
	p := ModelPlanner{Model: NewProviderCompleter(cfg, zap.NewNop()), MaxSteps: 6}
	result, err := p.GeneratePlan(context.Background(), &investigation.State{InvestigationID: "x"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Steps) != 1 {
		t.Fatalf("expected 1 step after dedup, got %d", len(result.Steps))
	}
}

func TestModelPlannerDropsBlankTitleSteps(t *testing.T) {
	plan := `{"reason":"r","steps":[{"id":"s1","title":"","tool":"nmap","priority":1},{"id":"s2","title":"Scan ports","tool":"nmap","priority":2}]}`
	body := `{"choices":[{"message":{"content":` + jsonEscape2(plan) + `}}]}`
	srv := newFixTestServer(t, body)
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "k", BaseURL: srv.URL, Model: "m"}
	p := ModelPlanner{Model: NewProviderCompleter(cfg, zap.NewNop()), MaxSteps: 6}
	result, err := p.GeneratePlan(context.Background(), &investigation.State{InvestigationID: "x"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Steps) != 1 {
		t.Fatalf("expected 1 step after blank filter, got %d", len(result.Steps))
	}
}

// --- Issue 10: unlimited-budget conclude bug ---

func TestDefaultControllerDoesNotConcludeUnlimitedBudget(t *testing.T) {
	ctrl := &DefaultController{
		Evaluator: DeterministicEvaluator{},
		Governor:  DeterministicGovernor{},
	}
	// BudgetTokens == 0 means unlimited — the controller must not conclude.
	state := &investigation.State{
		InvestigationID: "inv-unlimited",
		Usage:           investigation.ResourceUsage{TokenBudget: 0, TokensUsed: 9999},
		Checks:          []investigation.Check{{ID: "A", Question: "q", Required: true, Status: investigation.CheckPending}},
	}
	d, err := ctrl.Next(context.Background(), state)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Action == "conclude" {
		t.Fatalf("controller concluded an investigation with unlimited budget (TokenBudget=0)")
	}
}

func TestDefaultControllerConcludesExhaustedBudget(t *testing.T) {
	ctrl := &DefaultController{
		Evaluator: DeterministicEvaluator{},
		Governor:  DeterministicGovernor{},
	}
	state := &investigation.State{
		InvestigationID: "inv-exhausted",
		Usage:           investigation.ResourceUsage{TokenBudget: 100, TokensUsed: 100},
		Checks:          []investigation.Check{{ID: "A", Question: "q", Required: true, Status: investigation.CheckPending}},
	}
	d, err := ctrl.Next(context.Background(), state)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if d.Action != "conclude" {
		t.Fatalf("expected conclude on exhausted budget, got %q", d.Action)
	}
}

// helpers

func unmarshalJSON(b []byte, v interface{}) error {
	return json.Unmarshal(b, v)
}

func jsonEscape2(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func min2(a, b int) int {
	if a < b {
		return a
	}
	return b
}
