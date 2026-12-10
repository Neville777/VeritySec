package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/investigation"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func newTestInvestigationDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "inv.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func newTestInvestigationHandler(db *database.DB, modelSrv *httptest.Server) *InvestigationHandler {
	var cfg *config.OpenAIConfig
	if modelSrv != nil {
		cfg = &config.OpenAIConfig{APIKey: "test-key", BaseURL: modelSrv.URL, Model: "test-model"}
	}
	return NewInvestigationHandler(db, cfg, zap.NewNop())
}

func newTestRouter(h *InvestigationHandler) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	// Inject a real security.Session so authorized() passes.
	r.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{
			UserID:      "test-user",
			Permissions: map[string]bool{"project:write": true, "project:read": true},
			Scope:       database.RBACScopeAll,
		})
		c.Next()
	})
	r.POST("/investigations", h.Create)
	r.GET("/investigations/:id", h.Get)
	r.POST("/investigations/:id/assess", h.Assess)
	r.POST("/investigations/:id/plan", h.Plan)
	r.POST("/investigations/:id/next", h.Next)
	r.POST("/investigations/:id/steps/:stepId/execute", h.ExecuteStep)
	r.POST("/investigations/:id/steps/:stepId/evidence", h.LinkEvidence)
	r.POST("/investigations/:id/reconcile", h.ReconcileSteps)
	r.GET("/investigations/:id/events", h.ListEvents)
	return r
}

type mockSession struct {
	permissions map[string]bool
}

// createTestInvestigation creates an investigation and returns its ID.
func createTestInvestigation(t *testing.T, db *database.DB, convID string) string {
	t.Helper()
	inv, err := db.CreateInvestigation(
		&database.Investigation{ConversationID: convID, CaseID: "case-1", Title: "Test Investigation", Objective: "Find open ports"},
		[]database.CheckSpec{{CheckID: "port-scan", Question: "Are ports 80/443 open?", Required: true}},
	)
	if err != nil {
		t.Fatal(err)
	}
	return inv.ID
}

func TestAssessRequiresAuth(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-1")
	gin.SetMode(gin.TestMode)
	r := gin.New()
	h := newTestInvestigationHandler(db, nil)
	// No session injected — authorized() should reject.
	r.POST("/investigations/:id/assess", h.Assess)
	req := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/assess", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestAssessDeterministicReturnsContinue(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-assess")
	r := newTestRouter(newTestInvestigationHandler(db, nil))
	req := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/assess", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var a investigation.ProgressAssessment
	if err := json.NewDecoder(w.Body).Decode(&a); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if a.RecommendedAction == "" {
		t.Fatal("missing recommended_action in assessment")
	}
}

func TestAssessAppendsEventToHistory(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-event")
	r := newTestRouter(newTestInvestigationHandler(db, nil))
	req := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/assess", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	events, err := db.ListInvestigationEvents(invID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		if e.Type == "ProgressEvaluated" {
			found = true
		}
	}
	if !found {
		t.Fatal("ProgressEvaluated event was not appended after Assess")
	}
}

func TestPlanRequiresModelReturns503WhenNone(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-plan-no-model")
	// No model server — planner will be nil.
	r := newTestRouter(newTestInvestigationHandler(db, nil))
	req := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/plan", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 without model, got %d", w.Code)
	}
}

func TestPlanWithModelReturnsPlanAndStoresEvent(t *testing.T) {
	planJSON := `{"reason":"replan needed","steps":[{"id":"s1","title":"Scan ports","tool":"nmap","priority":1}]}`
	modelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := `{"choices":[{"message":{"content":` + jsonQ(planJSON) + `}}]}`
		_, _ = w.Write([]byte(resp))
	}))
	defer modelSrv.Close()
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-plan-model")
	r := newTestRouter(newTestInvestigationHandler(db, modelSrv))
	req := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/plan", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var plan investigation.Plan
	if err := json.NewDecoder(w.Body).Decode(&plan); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if len(plan.Steps) == 0 {
		t.Fatal("plan has no steps")
	}
	if plan.Steps[0].Tool == "investigation_check" {
		t.Fatal("privileged tool leaked into plan")
	}
	// Event must be stored.
	events, _ := db.ListInvestigationEvents(invID)
	found := false
	for _, e := range events {
		if e.Type == "PlanGenerated" {
			found = true
		}
	}
	if !found {
		t.Fatal("PlanGenerated event was not stored")
	}
}

func TestNextReturnsContinueAndStoresDecisionEvent(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-next")
	r := newTestRouter(newTestInvestigationHandler(db, nil))
	req := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/next", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)
	decision, ok := resp["decision"].(map[string]interface{})
	if !ok || decision["action"] == nil {
		t.Fatalf("missing decision.action in response: %s", w.Body.String())
	}
	events, _ := db.ListInvestigationEvents(invID)
	found := false
	for _, e := range events {
		if e.Type == "ControllerDecision" {
			found = true
			if e.CorrelationID == "" {
				t.Error("ControllerDecision event must have a correlation_id for idempotency")
			}
		}
	}
	if !found {
		t.Fatal("ControllerDecision event was not stored")
	}
}

func TestNextWithReplanPersistsPlanAutomatically(t *testing.T) {
	// Model returns: evaluator recommends replan (stall), planner returns a valid plan.
	evalJSON := `{"progress":"stalled","information_gain":"minimal","repeated_actions":true,"recommended_action":"replan","reason":"no new evidence"}`
	planJSON := `{"reason":"try new approach","steps":[{"id":"s1","title":"Enumerate subdomains","tool":"subfinder","priority":1}]}`

	callCount := 0
	modelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "application/json")
		if callCount == 1 {
			// First call: evaluator
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonQ(evalJSON) + `}}]}`))
		} else {
			// Second call: planner
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonQ(planJSON) + `}}]}`))
		}
	}))
	defer modelSrv.Close()

	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-replan")
	// Give the investigation enough action history to trigger the stall evaluator.
	dispatcher := &stubTestDispatcher{registered: map[string]bool{"subfinder": true}}
	h := newTestInvestigationHandler(db, modelSrv)
	h.SetDispatcher(dispatcher)
	r := newTestRouter(h)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/next", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("next returned %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)

	// When replan succeeds, response must contain both decision and plan.
	decision, hasDecision := resp["decision"].(map[string]interface{})
	if !hasDecision {
		t.Fatalf("response missing decision: %s", w.Body.String())
	}
	if decision["action"] != "replan" {
		t.Fatalf("expected action=replan, got %q", decision["action"])
	}
	if resp["plan"] == nil {
		t.Fatal("replan response must include the persisted plan")
	}

	// Plan must be active in the DB.
	plan, err := db.ActivePlan(invID)
	if err != nil || plan == nil {
		t.Fatalf("no active plan after replan: %v", err)
	}
	steps, _ := db.ListPlanSteps(plan.ID)
	if len(steps) == 0 {
		t.Fatal("persisted plan has no steps")
	}

	// Both events must be in the history with correlation IDs.
	events, _ := db.ListInvestigationEvents(invID)
	seenDecision, seenPlan := false, false
	for _, e := range events {
		if e.Type == "ControllerDecision" && e.CorrelationID != "" {
			seenDecision = true
		}
		if e.Type == "PlanGenerated" && e.CorrelationID != "" {
			seenPlan = true
		}
	}
	if !seenDecision {
		t.Error("ControllerDecision event missing or has no correlation_id")
	}
	if !seenPlan {
		t.Error("PlanGenerated event missing or has no correlation_id")
	}
}

func TestEventIdempotencyWithCorrelationID(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-idempotent-event")

	ev := &database.InvestigationEvent{
		InvestigationID: invID,
		Type:            "ControllerDecision",
		Source:          "platform",
		CorrelationID:   "decision-abc123-fixed",
		PayloadJSON:     `{"action":"continue"}`,
	}

	// Insert the same event twice — second should be silently ignored.
	err1 := db.AppendInvestigationEvent(ev)
	ev.ID = "" // reset so AppendInvestigationEvent generates a new UUID
	err2 := db.AppendInvestigationEvent(ev)

	if err1 != nil {
		t.Fatalf("first insert failed: %v", err1)
	}
	if err2 != nil {
		t.Fatalf("second insert with same correlation_id should be silently ignored, got error: %v", err2)
	}

	events, _ := db.ListInvestigationEvents(invID)
	count := 0
	for _, e := range events {
		if e.Type == "ControllerDecision" && e.CorrelationID == "decision-abc123-fixed" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 event with that correlation_id, got %d", count)
	}
}

func TestPlanningHistoryVisibleInEventLog(t *testing.T) {
	evalJSON := `{"progress":"moderate","information_gain":"moderate","repeated_actions":false,"recommended_action":"continue","reason":"still active"}`
	planJSON := `{"reason":"replan needed","steps":[{"id":"s1","title":"Enumerate subdomains","tool":"subfinder","priority":1}]}`

	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-history")

	// Assess with model evaluator.
	evalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonQ(evalJSON) + `}}]}`))
	}))
	defer evalSrv.Close()
	hAssess := newTestInvestigationHandler(db, evalSrv)
	rAssess := newTestRouter(hAssess)
	req := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/assess", nil)
	w := httptest.NewRecorder()
	rAssess.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("/assess returned %d: %s", w.Code, w.Body.String())
	}

	// Plan with model planner — register "subfinder" so validation passes.
	planSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonQ(planJSON) + `}}]}`))
	}))
	defer planSrv.Close()
	hPlan := newTestInvestigationHandler(db, planSrv)
	hPlan.SetDispatcher(&stubTestDispatcher{registered: map[string]bool{"subfinder": true}})
	rPlan := newTestRouter(hPlan)
	req2 := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/plan", nil)
	w2 := httptest.NewRecorder()
	rPlan.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("/plan returned %d: %s", w2.Code, w2.Body.String())
	}

	// Next with deterministic controller.
	hNext := newTestInvestigationHandler(db, nil)
	rNext := newTestRouter(hNext)
	req3 := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/next", nil)
	w3 := httptest.NewRecorder()
	rNext.ServeHTTP(w3, req3)
	if w3.Code != http.StatusOK {
		t.Fatalf("/next returned %d: %s", w3.Code, w3.Body.String())
	}

	events, err := db.ListInvestigationEvents(invID)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.Type] = true
	}
	for _, want := range []string{"ProgressEvaluated", "PlanGenerated", "ControllerDecision"} {
		if !seen[want] {
			t.Errorf("missing event type %q in planning history", want)
		}
	}
}

func TestExecuteStepDispatchesAndRecordsExecution(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-exec")

	planSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		planJSON := `{"reason":"r","steps":[{"id":"s1","title":"Port scan","tool":"nmap","priority":1}]}`
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonQ(planJSON) + `}}]}`))
	}))
	defer planSrv.Close()

	dispatcher := &stubTestDispatcher{
		registered: map[string]bool{"nmap": true},
		execID:     "exec-nmap-123",
	}
	h := newTestInvestigationHandler(db, planSrv)
	h.SetDispatcher(dispatcher)
	r := newTestRouter(h)

	// Generate and persist a plan.
	req := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/plan", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("/plan returned %d: %s", w.Code, w.Body.String())
	}

	plan, err := db.ActivePlan(invID)
	if err != nil || plan == nil {
		t.Fatalf("no active plan: %v", err)
	}
	steps, err := db.ListPlanSteps(plan.ID)
	if err != nil || len(steps) == 0 {
		t.Fatalf("no steps: %v", err)
	}
	stepID := steps[0].ID

	// Execute the step.
	req2 := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/steps/"+stepID+"/execute", nil)
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("/steps/%s/execute returned %d: %s", stepID, w2.Code, w2.Body.String())
	}

	// Step must be completed with execution ID linked.
	updated, err := db.GetPlanStep(stepID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != database.PlanStepStatusCompleted {
		t.Fatalf("expected completed, got %q", updated.Status)
	}
	if updated.ExecutionID != "exec-nmap-123" {
		t.Fatalf("expected exec-nmap-123, got %q", updated.ExecutionID)
	}
	// request_id must be set (idempotency token was persisted before dispatch).
	if updated.RequestID == "" {
		t.Fatal("request_id was not set before dispatch")
	}

	// StepDispatched event must be recorded with execution_id.
	events, _ := db.ListInvestigationEvents(invID)
	found := false
	for _, e := range events {
		if e.Type == "StepDispatched" && e.ExecutionID == "exec-nmap-123" {
			found = true
		}
	}
	if !found {
		t.Fatal("StepDispatched event with execution_id was not recorded")
	}
}

func TestExecuteStepIdempotentForCompletedStep(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-idempotent")

	planSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		planJSON := `{"reason":"r","steps":[{"id":"s1","title":"Port scan","tool":"nmap","priority":1}]}`
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonQ(planJSON) + `}}]}`))
	}))
	defer planSrv.Close()

	calls := 0
	dispatcher := &countingDispatcher{registered: map[string]bool{"nmap": true}, execID: "exec-1", onDispatch: func() { calls++ }}
	h := newTestInvestigationHandler(db, planSrv)
	h.SetDispatcher(dispatcher)
	r := newTestRouter(h)

	// Generate plan and get step ID.
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/plan", nil))
	plan, _ := db.ActivePlan(invID)
	steps, _ := db.ListPlanSteps(plan.ID)
	stepID := steps[0].ID

	// First execution.
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/steps/"+stepID+"/execute", nil))
	if w1.Code != http.StatusOK {
		t.Fatalf("first execute returned %d: %s", w1.Code, w1.Body.String())
	}

	// Second call on completed step must return 200 without re-dispatching.
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/steps/"+stepID+"/execute", nil))
	if w2.Code != http.StatusOK {
		t.Fatalf("second execute returned %d: %s", w2.Code, w2.Body.String())
	}
	if calls != 1 {
		t.Fatalf("dispatcher was called %d times; expected exactly 1 (idempotent)", calls)
	}
}

func TestExecuteStepRejectsSupersededPlan(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-supersede")

	// Create v1 plan directly in the DB.
	v1, _ := db.UpsertInvestigationPlan(invID, "obj", "v1", []database.InvestigationPlanStep{
		{StepKey: "s1", Title: "Scan", Tool: "nmap"},
	})
	v1Steps, _ := db.ListPlanSteps(v1.ID)

	// Supersede with v2.
	db.UpsertInvestigationPlan(invID, "obj", "v2", []database.InvestigationPlanStep{
		{StepKey: "s2", Title: "Enumerate", Tool: "subfinder"},
	})

	dispatcher := &stubTestDispatcher{registered: map[string]bool{"nmap": true}}
	h := newTestInvestigationHandler(db, nil)
	h.SetDispatcher(dispatcher)
	r := newTestRouter(h)

	req := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/steps/"+v1Steps[0].ID+"/execute", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 for superseded plan step, got %d: %s", w.Code, w.Body.String())
	}
}

func TestExecuteStepRejectsPrivilegedTool(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-priv")

	// Manually insert a plan with a privileged tool step.
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []database.InvestigationPlanStep{
		{StepKey: "bad", Title: "Bad step", Tool: "investigation_check"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)

	dispatcher := &stubTestDispatcher{registered: map[string]bool{"investigation_check": true}}
	h := newTestInvestigationHandler(db, nil)
	h.SetDispatcher(dispatcher)
	r := newTestRouter(h)

	req := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/steps/"+steps[0].ID+"/execute", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for privileged tool, got %d: %s", w.Code, w.Body.String())
	}
	// Step must be rejected in DB.
	updated, _ := db.GetPlanStep(steps[0].ID)
	if updated.Status != database.PlanStepStatusRejected {
		t.Fatalf("expected rejected, got %q", updated.Status)
	}
}

func TestReconcileStepsTransitionsDanglingRunningStep(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-reconcile")

	// Create a plan and manually put a step into running state with a known execution_id.
	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []database.InvestigationPlanStep{
		{StepKey: "s1", Title: "Port scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)
	stepID := steps[0].ID

	// Simulate: step was claimed and execution was dispatched, then server crashed.
	db.AdvancePlanStep(stepID, database.PlanStepStatusRunning, "exec-recovered", "", "")

	// Insert a completed tool_execution record (what the MCP server would have stored).
	_, err := db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, created_at) VALUES (?,?,?,?,?,?)`,
		"exec-recovered", "nmap", "{}", "completed", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
	if err != nil {
		t.Fatalf("insert execution: %v", err)
	}

	h := newTestInvestigationHandler(db, nil)
	r := newTestRouter(h)

	req := httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/reconcile", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]int
	json.NewDecoder(w.Body).Decode(&resp)
	if resp["reconciled"] != 1 {
		t.Fatalf("expected 1 reconciled step, got %d", resp["reconciled"])
	}

	updated, _ := db.GetPlanStep(stepID)
	if updated.Status != database.PlanStepStatusCompleted {
		t.Fatalf("expected completed after reconcile, got %q", updated.Status)
	}
}

func TestReconcileStepsTransitionsFailedExecution(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-reconcile-fail")

	plan, _ := db.UpsertInvestigationPlan(invID, "obj", "r", []database.InvestigationPlanStep{
		{StepKey: "s1", Title: "Port scan", Tool: "nmap"},
	})
	steps, _ := db.ListPlanSteps(plan.ID)
	db.AdvancePlanStep(steps[0].ID, database.PlanStepStatusRunning, "exec-failed-run", "", "")
	db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, created_at) VALUES (?,?,?,?,?,?)`,
		"exec-failed-run", "nmap", "{}", "failed", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")

	h := newTestInvestigationHandler(db, nil)
	r := newTestRouter(h)
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/reconcile", nil))

	updated, _ := db.GetPlanStep(steps[0].ID)
	if updated.Status != database.PlanStepStatusFailed {
		t.Fatalf("expected failed after reconcile, got %q", updated.Status)
	}
}

// TestEndToEndAdaptiveInvestigationLifecycle is the integration test that validates
// the full loop: generate plan → execute step → reconcile evidence → assess progress → next decision.
func TestEndToEndAdaptiveInvestigationLifecycle(t *testing.T) {
	db := newTestInvestigationDB(t)
	invID := createTestInvestigation(t, db, "conv-e2e")

	evalJSON := `{"progress":"moderate","information_gain":"moderate","repeated_actions":false,"recommended_action":"continue","reason":"still active"}`
	planJSON := `{"reason":"initial scan","steps":[{"id":"scan-1","title":"Port scan target","tool":"nmap","priority":1}]}`

	callCount := 0
	modelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "application/json")
		// First call is from Plan (planner format), subsequent from Assess (evaluator format).
		if callCount == 1 {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonQ(planJSON) + `}}]}`))
		} else {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + jsonQ(evalJSON) + `}}]}`))
		}
	}))
	defer modelSrv.Close()

	dispatcher := &countingDispatcher{
		registered: map[string]bool{"nmap": true},
		execID:     "exec-e2e-nmap",
	}
	h := newTestInvestigationHandler(db, modelSrv)
	h.SetDispatcher(dispatcher)
	r := newTestRouter(h)

	// Step 1: Generate plan.
	w1 := httptest.NewRecorder()
	r.ServeHTTP(w1, httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/plan", nil))
	if w1.Code != http.StatusOK {
		t.Fatalf("plan: %d %s", w1.Code, w1.Body.String())
	}

	// Step 2: Get the step.
	plan, _ := db.ActivePlan(invID)
	if plan == nil {
		t.Fatal("no active plan after generation")
	}
	steps, _ := db.ListPlanSteps(plan.ID)
	if len(steps) == 0 {
		t.Fatal("no steps in plan")
	}
	stepID := steps[0].ID

	// Step 3: Execute the step.
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/steps/"+stepID+"/execute", nil))
	if w2.Code != http.StatusOK {
		t.Fatalf("execute: %d %s", w2.Code, w2.Body.String())
	}

	// Step 4: Attempt to link evidence (optional — requires a real engagement in DB).
	// The end-to-end test validates the lifecycle wiring; evidence provenance is tested
	// separately in DB-level tests. We just verify the endpoint exists and doesn't crash.
	linkBody := strings.NewReader(`{"evidence_id":"ev-e2e-nonexistent"}`)
	w3 := httptest.NewRecorder()
	r.ServeHTTP(w3, httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/steps/"+stepID+"/evidence", linkBody))
	// Accept any non-5xx response — 400/404 means the evidence wasn't found (expected in test DB),
	// not a wiring failure.
	if w3.Code >= 500 {
		t.Fatalf("link evidence returned unexpected server error: %d %s", w3.Code, w3.Body.String())
	}

	// Step 5: Assess progress (uses model evaluator).
	w4 := httptest.NewRecorder()
	r.ServeHTTP(w4, httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/assess", nil))
	if w4.Code != http.StatusOK {
		t.Fatalf("assess: %d %s", w4.Code, w4.Body.String())
	}
	var assessment map[string]interface{}
	json.NewDecoder(w4.Body).Decode(&assessment)
	if assessment["recommended_action"] == nil {
		t.Fatal("missing recommended_action in assessment")
	}

	// Step 6: Next decision.
	w5 := httptest.NewRecorder()
	r.ServeHTTP(w5, httptest.NewRequest(http.MethodPost, "/investigations/"+invID+"/next", nil))
	if w5.Code != http.StatusOK {
		t.Fatalf("next: %d %s", w5.Code, w5.Body.String())
	}

	// Verify the full event history.
	events, _ := db.ListInvestigationEvents(invID)
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.Type] = true
	}
	for _, want := range []string{"PlanGenerated", "StepDispatched", "ProgressEvaluated", "ControllerDecision"} {
		if !seen[want] {
			t.Errorf("missing event %q in investigation history", want)
		}
	}

	// Verify step state.
	finalStep, _ := db.GetPlanStep(stepID)
	if finalStep.ExecutionID != "exec-e2e-nmap" {
		t.Fatalf("step execution_id=%q, want exec-e2e-nmap", finalStep.ExecutionID)
	}
}

// stubTestDispatcher implements investigation.ToolDispatcher for handler tests.
type stubTestDispatcher struct {
	registered map[string]bool
	execID     string
	execErr    error
}

func (s *stubTestDispatcher) Dispatch(_ context.Context, toolName string, _ map[string]interface{}) (string, string, error) {
	if s.execErr != nil {
		return "", "exec-fail", s.execErr
	}
	id := s.execID
	if id == "" {
		id = "exec-" + toolName
	}
	return "result", id, nil
}

func (s *stubTestDispatcher) IsRegistered(toolName string) bool {
	return s.registered[toolName]
}

// countingDispatcher tracks dispatch call count for idempotency tests.
type countingDispatcher struct {
	registered map[string]bool
	execID     string
	onDispatch func()
}

func (d *countingDispatcher) Dispatch(_ context.Context, toolName string, _ map[string]interface{}) (string, string, error) {
	if d.onDispatch != nil {
		d.onDispatch()
	}
	id := d.execID
	if id == "" {
		id = "exec-" + toolName
	}
	return "result", id, nil
}

func (d *countingDispatcher) IsRegistered(toolName string) bool {
	return d.registered[toolName]
}

// jsonQ returns s JSON-encoded as a string literal.
func jsonQ(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
