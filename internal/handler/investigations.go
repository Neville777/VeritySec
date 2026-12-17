package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"veritysec/internal/adaptive"
	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/investigation"
	"veritysec/internal/mcp"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

type investigationCheckRequest struct {
	CheckID  string `json:"check_id"`
	Question string `json:"question"`
	Required bool   `json:"required"`
}

type createInvestigationRequest struct {
	ProjectID      string                      `json:"project_id"`
	EngagementID   string                      `json:"engagement_id"`
	ConversationID string                      `json:"conversation_id"`
	CaseID         string                      `json:"case_id"`
	Title          string                      `json:"title"`
	Objective      string                      `json:"objective"`
	BudgetTokens   int                         `json:"budget_tokens"`
	Deadline       string                      `json:"deadline"`
	Checks         []investigationCheckRequest `json:"checks"`
}

func (h *InvestigationHandler) Create(c *gin.Context) {
	var req createInvestigationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !h.authorizeCreateResources(c, &req) {
		return
	}
	specs := make([]database.CheckSpec, 0, len(req.Checks))
	for _, ch := range req.Checks {
		specs = append(specs, database.CheckSpec{CheckID: ch.CheckID, Question: ch.Question, Required: ch.Required})
	}
	inv, err := h.db.CreateInvestigation(&database.Investigation{
		ProjectID: req.ProjectID, EngagementID: req.EngagementID, ConversationID: req.ConversationID,
		CaseID: req.CaseID, Title: req.Title, Objective: req.Objective,
		BudgetTokens: req.BudgetTokens, Deadline: req.Deadline,
	}, specs)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, inv)
}

// authorizeCreateResources applies resource-level authorization to every
// parent supplied by the caller. Creating an investigation is how work is
// injected into an environment, so the parent IDs must be owned, assigned, or
// otherwise accessible to this session, not merely known.
func (h *InvestigationHandler) authorizeCreateResources(c *gin.Context, req *createInvestigationRequest) bool {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return false
	}
	scope := session.ScopeFor("project:write")
	req.ConversationID = strings.TrimSpace(req.ConversationID)
	req.ProjectID = strings.TrimSpace(req.ProjectID)
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	if req.ConversationID != "" && !h.db.UserCanAccessResource(session.UserID, scope, "conversation", req.ConversationID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "no access to this conversation"})
		return false
	}
	if req.ProjectID != "" && !h.db.UserCanAccessResource(session.UserID, scope, "project", req.ProjectID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "no access to this project"})
		return false
	}
	if req.EngagementID != "" && !h.db.UserCanAccessEngagement(session.UserID, scope, req.EngagementID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "no access to this engagement"})
		return false
	}
	return true
}

func (h *InvestigationHandler) Get(c *gin.Context) {
	inv, err := h.db.GetInvestigation(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	checks, err := h.db.ListInvestigationChecks(inv.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"investigation": inv, "checks": checks})
}

func (h *InvestigationHandler) SetCheck(c *gin.Context) {
	var req struct {
		Status   string `json:"status"`
		Evidence string `json:"evidence"`
		Notes    string `json:"notes"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	check, err := h.db.SetInvestigationCheck(c.Param("id"), c.Param("checkId"), req.Status, req.Evidence, req.Notes)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, check)
}

func (h *InvestigationHandler) Finalize(c *gin.Context) {
	inv, err := h.db.FinalizeInvestigation(c.Param("id"), "manual")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, inv)
}

func (h *InvestigationHandler) ListEvents(c *gin.Context) {
	events, err := h.db.ListInvestigationEvents(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"events": events})
}

func (h *InvestigationHandler) ListObjectives(c *gin.Context) {
	objectives, err := h.db.ListInvestigationObjectives(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"objectives": objectives})
}

func (h *InvestigationHandler) AddObjective(c *gin.Context) {
	var req struct {
		ParentID string `json:"parent_id"`
		Title    string `json:"title"`
		Question string `json:"question"`
		Source   string `json:"source"`
		Priority int    `json:"priority"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	o, err := h.db.AddInvestigationObjective(&database.InvestigationObjective{
		InvestigationID: c.Param("id"), ParentID: req.ParentID, Title: req.Title, Question: req.Question,
		Source: req.Source, Status: "proposed", Priority: req.Priority,
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	_ = h.db.AppendInvestigationEvent(&database.InvestigationEvent{
		InvestigationID: c.Param("id"), Type: "ObjectiveProposed", Source: o.Source,
		PayloadJSON: `{"objective_id":"` + o.ID + `"}`,
	})
	c.JSON(http.StatusOK, o)
}

func (h *InvestigationHandler) ApproveObjective(c *gin.Context) {
	o, err := h.db.ApproveInvestigationObjective(c.Param("id"), c.Param("objectiveId"), 8, 50000)
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, o)
}

// Assess exposes the platform-owned progress evaluator. It does not mutate the investigation
// outcome; it appends an event and returns the current structured assessment.
func (h *InvestigationHandler) Assess(c *gin.Context) {
	if !h.authorizedRead(c) {
		return
	}
	inv, state, err := h.loadState(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	assessment, err := h.controllerForConversation(inv.ConversationID).Evaluator.EvaluateProgress(ctx, state)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	payload, _ := json.Marshal(map[string]string{
		"progress":           assessment.Progress,
		"recommended_action": assessment.RecommendedAction,
	})
	if evErr := h.db.AppendInvestigationEvent(&database.InvestigationEvent{
		InvestigationID: inv.ID, Type: "ProgressEvaluated", Source: "platform",
		PayloadJSON: string(payload),
	}); evErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "assessment completed but failed to record event: " + evErr.Error()})
		return
	}
	c.JSON(http.StatusOK, assessment)
}

// InvestigationHandler exposes the platform-owned investigation controller.
type InvestigationHandler struct {
	db         *database.DB
	controller *adaptive.DefaultController
	dispatcher investigation.ToolDispatcher // nil when no MCP server is wired in
	config     *config.Config
	logger     *zap.Logger
}

func NewInvestigationHandler(db *database.DB, cfg *config.OpenAIConfig, logger *zap.Logger) *InvestigationHandler {
	return &InvestigationHandler{
		db:         db,
		controller: adaptive.NewController(cfg, logger),
		logger:     logger,
	}
}

// SetConfig wires the live configuration used to resolve each investigation
// conversation's serving channel for planner and evaluator model calls.
func (h *InvestigationHandler) SetConfig(cfg *config.Config) {
	h.config = cfg
}

func (h *InvestigationHandler) controllerForConversation(conversationID string) *adaptive.DefaultController {
	if h.config != nil {
		oa, _, ok := resolveAIChannelConfig(h.config, h.db, conversationID, "")
		if !ok {
			oa = config.OpenAIConfig{}
		}
		return adaptive.NewController(&oa, h.logger)
	}
	return h.controller
}

// SetDispatcher wires the MCP tool dispatcher so the handler can execute plan steps.
func (h *InvestigationHandler) SetDispatcher(d investigation.ToolDispatcher) {
	h.dispatcher = d
}

// Plan runs the controller's planner against the current investigation state,
// persists the canonical plan in the database, and records a PlanGenerated event.
// Any previous active plan is superseded. Returns the new plan with its steps.
func (h *InvestigationHandler) Plan(c *gin.Context) {
	if !h.authorized(c) {
		return
	}
	inv, state, err := h.loadState(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if inv.Status != "pending" && inv.Status != "running" {
		c.JSON(http.StatusConflict, gin.H{"error": "investigation is not active"})
		return
	}
	ctrl := h.controllerForConversation(inv.ConversationID)
	if ctrl.Planner == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "no planner is configured (requires a model channel)"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	plan, err := ctrl.Planner.GeneratePlan(ctx, state)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// Validate every step before persisting — rejected steps are dropped, not stored.
	validSteps, rejectedKeys := h.validatePlanSteps(plan.Steps)
	if len(validSteps) == 0 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{
			"error":    "all proposed plan steps were rejected during validation",
			"rejected": rejectedKeys,
		})
		return
	}

	dbPlan, err := h.db.UpsertInvestigationPlan(inv.ID, inv.Objective, plan.Reason, validSteps)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist plan: " + err.Error()})
		return
	}

	steps, _ := h.db.ListPlanSteps(dbPlan.ID)
	payload, _ := json.Marshal(map[string]interface{}{
		"plan_id":  dbPlan.ID,
		"version":  dbPlan.Version,
		"steps":    len(validSteps),
		"rejected": len(rejectedKeys),
	})
	if evErr := h.db.AppendInvestigationEvent(&database.InvestigationEvent{
		InvestigationID: inv.ID, Type: "PlanGenerated", Source: "planner",
		PayloadJSON: string(payload),
	}); evErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "plan persisted but failed to record event: " + evErr.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"plan":     dbPlan,
		"steps":    steps,
		"rejected": rejectedKeys,
	})
}

// ExecuteStep dispatches one approved plan step through the platform's tool execution
// infrastructure. The step must belong to the investigation's active plan.
//
// Security: the caller's principal is injected into the dispatch context so the MCP
// tool authorizer enforces user permissions, project scope and tool-specific policy.
//
// Idempotency: a stable request_id is assigned and persisted before dispatch. If the
// handler is called again for the same step (e.g. after a crash), ClaimPlanStepForDispatch
// returns the existing claim and the handler reconciles rather than re-dispatching.
func (h *InvestigationHandler) ExecuteStep(c *gin.Context) {
	if !h.authorized(c) {
		return
	}
	if h.dispatcher == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "tool dispatcher is not configured"})
		return
	}
	invID := c.Param("id")
	stepID := c.Param("stepId")

	// Verify the step belongs to this investigation's active plan (issue D — replan safety).
	plan, err := h.db.ActivePlan(invID)
	if err != nil || plan == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "no active plan for this investigation"})
		return
	}
	step, err := h.db.GetPlanStep(stepID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if step.PlanID != plan.ID {
		c.JSON(http.StatusConflict, gin.H{"error": "step does not belong to the active plan — superseded plans cannot authorize new execution"})
		return
	}
	if step.Status == database.PlanStepStatusCompleted || step.Status == database.PlanStepStatusSkipped {
		// Already done — return success without re-executing (idempotent for completed steps).
		c.JSON(http.StatusOK, step)
		return
	}
	if step.Status == database.PlanStepStatusRejected || step.Status == database.PlanStepStatusFailed {
		c.JSON(http.StatusConflict, gin.H{"error": fmt.Sprintf("step is in terminal status %q and cannot be retried", step.Status)})
		return
	}

	// Optional args from request body.
	var args map[string]interface{}
	_ = c.ShouldBindJSON(&args)
	if args == nil {
		args = map[string]interface{}{}
	}

	// Validate before claiming (issue A — validate before any state change).
	planStep := investigation.PlanStep{ID: step.StepKey, Title: step.Title, Tool: step.Tool, Agent: step.Agent}
	if ve := investigation.ValidateStep(planStep, h.dispatcher); ve != nil {
		if advErr := h.db.AdvancePlanStep(step.ID, database.PlanStepStatusRejected, "", "", ve.Reason); advErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "validation failed and status update failed: " + advErr.Error()})
			return
		}
		if evErr := h.db.AppendInvestigationEvent(&database.InvestigationEvent{
			InvestigationID: invID, Type: "StepRejected", Source: "platform",
			PayloadJSON: string(mustJSON(map[string]string{"step_id": step.ID, "reason": ve.Reason})),
		}); evErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "step rejected but event record failed: " + evErr.Error()})
			return
		}
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": ve.Error()})
		return
	}

	// Issue B — idempotency: assign a stable request_id and claim the step atomically.
	// If the step already has a request_id, a previous attempt started — reconcile instead.
	requestID := fmt.Sprintf("req-%s-%d", step.ID[:8], time.Now().UnixMilli())
	claimed, fresh, claimErr := h.db.ClaimPlanStepForDispatch(step.ID, requestID)
	if claimErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to claim step: " + claimErr.Error()})
		return
	}
	if !fresh {
		// Step was already claimed — reconcile: if it finished, return its result.
		if claimed.Status == database.PlanStepStatusCompleted || claimed.Status == database.PlanStepStatusFailed {
			c.JSON(http.StatusOK, gin.H{"step": claimed, "reconciled": true})
			return
		}
		// Still running from a previous attempt — return 409 so caller can poll or cancel.
		c.JSON(http.StatusConflict, gin.H{
			"error":      "step is already running (request_id exists); poll for completion or cancel before retrying",
			"request_id": claimed.RequestID,
			"step":       claimed,
		})
		return
	}

	// Issue A — inject principal and investigation scope into dispatch context so the
	// MCP tool authorizer enforces the same permission checks as agent-driven execution.
	session, _ := security.CurrentSession(c)
	dispatchCtx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Minute)
	defer cancel()

	inv, invErr := h.db.GetInvestigation(invID)
	if invErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": invErr.Error()})
		return
	}
	principal := authctx.NewPrincipalWithScopes(
		session.UserID, session.Username, session.Scope,
		session.Permissions, session.PermissionScopes,
	)
	dispatchCtx = authctx.WithPrincipal(dispatchCtx, principal)
	dispatchCtx = mcp.WithMCPConversationID(dispatchCtx, inv.ConversationID)
	if inv.EngagementID != "" {
		if projectID, projErr := h.db.GetConversationProjectID(inv.ConversationID); projErr == nil && projectID != "" {
			dispatchCtx = mcp.WithMCPProjectID(dispatchCtx, projectID)
		}
	}

	executionID, execErr := investigation.ExecuteStep(dispatchCtx, planStep, args, h.dispatcher)

	if execErr != nil {
		_ = h.db.AdvancePlanStep(step.ID, database.PlanStepStatusFailed, executionID, "", execErr.Error(),
			database.PlanStepStatusRunning)
		if evErr := h.db.AppendInvestigationEvent(&database.InvestigationEvent{
			InvestigationID: invID, Type: "StepFailed", Source: "platform",
			ExecutionID: executionID,
			PayloadJSON: string(mustJSON(map[string]string{"step_id": step.ID, "execution_id": executionID, "error": execErr.Error()})),
		}); evErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "step failed and event record failed: " + evErr.Error(), "execution_id": executionID})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": execErr.Error(), "execution_id": executionID})
		return
	}

	// Mark completed and record the execution link.
	// Guard: only advance from running — prevents double-completion with conflicting IDs.
	if advErr := h.db.AdvancePlanStep(step.ID, database.PlanStepStatusCompleted, executionID, "", "",
		database.PlanStepStatusRunning); advErr != nil {
		// Issue E — execution happened but we can't update state. Return the execution ID
		// so the caller can reconcile; do not silently lose it.
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":        "step executed but status update failed — execution ID must be reconciled manually",
			"execution_id": executionID,
			"step_id":      step.ID,
		})
		return
	}
	if evErr := h.db.AppendInvestigationEvent(&database.InvestigationEvent{
		InvestigationID: invID, Type: "StepDispatched", Source: "platform",
		ExecutionID: executionID,
		PayloadJSON: string(mustJSON(map[string]string{
			"step_id":      step.ID,
			"execution_id": executionID,
			"note":         "execution dispatched; evidence-driven completion is separate",
		})),
	}); evErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"error":        "step dispatched but event record failed — audit record is incomplete",
			"execution_id": executionID,
		})
		return
	}

	updated, _ := h.db.GetPlanStep(step.ID)
	c.JSON(http.StatusOK, updated)
}

// LinkEvidence links an evidence record to a dispatched step, marking it evidence-backed.
// This is the evidence-driven completion path: a step is dispatched first, then its
// evidence is linked here once the tool execution has produced an artifact.
func (h *InvestigationHandler) LinkEvidence(c *gin.Context) {
	if !h.authorized(c) {
		return
	}
	invID := c.Param("id")
	stepID := c.Param("stepId")

	var req struct {
		EvidenceID string `json:"evidence_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.EvidenceID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "evidence_id is required"})
		return
	}

	// Verify evidence belongs to this investigation's engagement scope.
	inv, err := h.db.GetInvestigation(invID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if inv.EngagementID != "" {
		ev, evErr := h.db.GetEvidence(req.EvidenceID)
		if evErr != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "evidence not found"})
			return
		}
		if ev.EngagementID != inv.EngagementID {
			c.JSON(http.StatusConflict, gin.H{"error": "evidence does not belong to this investigation's engagement"})
			return
		}
	}

	if err := h.db.LinkEvidenceToStep(stepID, req.EvidenceID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	payload, _ := json.Marshal(map[string]string{"step_id": stepID, "evidence_id": req.EvidenceID})
	if evErr := h.db.AppendInvestigationEvent(&database.InvestigationEvent{
		InvestigationID: invID, Type: "StepEvidenceLinked", Source: "platform",
		EvidenceID:  req.EvidenceID,
		PayloadJSON: string(payload),
	}); evErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "evidence linked but event record failed: " + evErr.Error()})
		return
	}
	updated, _ := h.db.GetPlanStep(stepID)
	c.JSON(http.StatusOK, updated)
}

// ReconcileSteps reconciles running plan steps whose tool executions have finished,
// and resets orphaned claims (steps claimed but never dispatched due to a crash).
// Safe to call repeatedly — idempotent.
func (h *InvestigationHandler) ReconcileSteps(c *gin.Context) {
	if !h.authorized(c) {
		return
	}
	invID := c.Param("id")
	orphaned, orphanErr := h.db.ReconcileOrphanedClaims(invID, 60)
	n, err := h.db.ReconcileRunningSteps(invID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	payload, _ := json.Marshal(map[string]int{"reconciled": n, "orphaned_reset": orphaned})
	_ = orphanErr
	_ = h.db.AppendInvestigationEvent(&database.InvestigationEvent{
		InvestigationID: invID, Type: "StepsReconciled", Source: "platform",
		PayloadJSON: string(payload),
	})
	c.JSON(http.StatusOK, gin.H{"reconciled": n, "orphaned_reset": orphaned})
}

// and returns the decision. It does not mutate the investigation directly but stores the decision
// as an event so it appears in the planning history.
// When the decision is "replan", it immediately generates, validates and persists the new plan
// so the caller receives both the decision and the ready-to-execute plan in one call.
func (h *InvestigationHandler) Next(c *gin.Context) {
	if !h.authorized(c) {
		return
	}
	inv, state, err := h.loadState(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
	defer cancel()
	decision, err := h.controllerForConversation(inv.ConversationID).Next(ctx, state)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// Correlation ID makes the decision event idempotent across concurrent instances.
	correlationID := fmt.Sprintf("decision-%s-%d", inv.ID[:8], time.Now().UnixMilli())
	payload, _ := json.Marshal(map[string]string{
		"action": decision.Action,
		"reason": decision.Reason,
	})
	if evErr := h.db.AppendInvestigationEvent(&database.InvestigationEvent{
		InvestigationID: inv.ID, Type: "ControllerDecision", Source: "platform",
		CorrelationID: correlationID,
		PayloadJSON:   string(payload),
	}); evErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "decision computed but failed to record event: " + evErr.Error()})
		return
	}

	// If the decision is replan and a plan was generated, immediately persist it.
	if decision.Action == "replan" && decision.Plan != nil {
		validSteps, rejectedKeys := h.validatePlanSteps(decision.Plan.Steps)
		if len(validSteps) > 0 {
			dbPlan, planErr := h.db.UpsertInvestigationPlan(inv.ID, inv.Objective, decision.Plan.Reason, validSteps)
			if planErr == nil {
				steps, _ := h.db.ListPlanSteps(dbPlan.ID)
				planPayload, _ := json.Marshal(map[string]interface{}{
					"plan_id":  dbPlan.ID,
					"version":  dbPlan.Version,
					"steps":    len(validSteps),
					"rejected": len(rejectedKeys),
					"source":   "replan",
				})
				_ = h.db.AppendInvestigationEvent(&database.InvestigationEvent{
					InvestigationID: inv.ID, Type: "PlanGenerated", Source: "planner",
					CorrelationID: fmt.Sprintf("plan-%s-%d", inv.ID[:8], dbPlan.Version),
					PayloadJSON:   string(planPayload),
				})
				c.JSON(http.StatusOK, gin.H{"decision": decision, "plan": dbPlan, "steps": steps, "rejected": rejectedKeys})
				return
			}
			decision.Reason += fmt.Sprintf(" (replan generated but could not be persisted: %v)", planErr)
		} else {
			decision.Reason += " (all proposed steps were rejected during validation)"
		}
	}

	c.JSON(http.StatusOK, gin.H{"decision": decision})
}

// validatePlanSteps filters a slice of PlanStep values through validation.
func (h *InvestigationHandler) validatePlanSteps(steps []investigation.PlanStep) ([]database.InvestigationPlanStep, []string) {
	var valid []database.InvestigationPlanStep
	var rejected []string
	for _, s := range steps {
		if ve := investigation.ValidateStep(s, h.dispatcher); ve != nil {
			rejected = append(rejected, fmt.Sprintf("%s: %s", s.ID, ve.Reason))
			continue
		}
		valid = append(valid, database.InvestigationPlanStep{
			StepKey: s.ID, Title: s.Title, Agent: s.Agent, Tool: s.Tool, Priority: s.Priority,
		})
	}
	return valid, rejected
}

// loadState builds an investigation.State from the DB for use by the adaptive layer.
func (h *InvestigationHandler) loadState(id string) (*database.Investigation, *investigation.State, error) {
	inv, err := h.db.GetInvestigation(id)
	if err != nil {
		return nil, nil, err
	}
	checks, err := h.db.ListInvestigationChecks(inv.ID)
	if err != nil {
		return nil, nil, err
	}
	state := &investigation.State{InvestigationID: inv.ID, Objective: inv.Objective}
	for _, ch := range checks {
		state.Checks = append(state.Checks, investigation.Check{
			ID: ch.CheckID, Question: ch.Question, Required: ch.Required,
			Status: investigation.CheckStatus(ch.Status), Evidence: ch.Evidence,
		})
	}
	if budget, used, ok := h.db.InvestigationRemainingBudget(inv.ConversationID); ok {
		state.Usage = investigation.ResourceUsage{TokensUsed: used, TokenBudget: budget}
	}
	if inv.EngagementID != "" {
		if evidence, err := h.db.ListEvidence(inv.EngagementID); err == nil {
			for _, e := range evidence {
				state.Evidence = append(state.Evidence, investigation.EvidenceRef{ID: e.ID, ExecutionID: e.ToolExecutionID, Kind: e.Kind})
			}
		}
		if hyps, err := h.db.ListHypotheses(inv.EngagementID); err == nil {
			for _, hyp := range hyps {
				state.Hypotheses = append(state.Hypotheses, investigation.Hypothesis{ID: hyp.ID, Statement: hyp.Title, Status: hyp.Status})
			}
		}
	}
	if execs, err := h.db.ListToolExecutionsByConversation(inv.ConversationID, 500); err == nil {
		for _, ex := range execs {
			outcome := "success"
			if ex.Status == "failed" || ex.Status == "blocked" {
				outcome = "failed"
			}
			state.Actions = append(state.Actions, investigation.ActionRecord{ID: ex.ID, Name: ex.ToolName, Outcome: outcome})
		}
	}
	return inv, state, nil
}

func (h *InvestigationHandler) authorized(c *gin.Context) bool {
	return h.authorizedWith(c, "project:write")
}

func (h *InvestigationHandler) authorizedRead(c *gin.Context) bool {
	return h.authorizedWith(c, "project:read")
}

func (h *InvestigationHandler) authorizedWith(c *gin.Context, permission string) bool {
	s, ok := security.CurrentSession(c)
	if !ok || !s.Permissions[permission] {
		c.JSON(http.StatusForbidden, gin.H{"error": permission + " is required"})
		return false
	}
	if id := strings.TrimSpace(c.Param("id")); id != "" && !h.db.UserCanAccessInvestigation(s.UserID, s.ScopeFor(permission), id) {
		c.JSON(http.StatusForbidden, gin.H{"error": "no access to this investigation"})
		return false
	}
	return true
}

func investigationContextBlock(db *database.DB, conversationID string) string {
	if db == nil {
		return ""
	}
	inv, err := db.ActiveInvestigationForConversation(strings.TrimSpace(conversationID))
	if err != nil || inv == nil {
		return ""
	}
	checks, err := db.ListInvestigationChecks(inv.ID)
	if err != nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Active Investigation Checklist (platform-controlled)\n")
	b.WriteString("Case: " + inv.CaseID + " — " + inv.Title + "\n")
	if inv.Objective != "" {
		b.WriteString("Objective: " + inv.Objective + "\n")
	}
	if inv.BudgetTokens > 0 {
		b.WriteString("Budget: " + strconv.Itoa(inv.BudgetTokens) + " tokens. If the run stops before every required item has a terminal result, the investigation is incomplete.\n")
	}
	for _, c := range checks {
		required := ""
		if c.Required {
			required = " (required)"
		}
		b.WriteString("- " + c.CheckID + required + ": " + c.Question + " [current: " + c.Status + "]\n")
	}
	b.WriteString("Record each result with investigation_check as soon as its evidence exists; do not defer results to the end. Use pass|fail|inconclusive|not_tested; pass requires evidence. Do not report success while any required check is pending. Once every required check is terminal, stop and summarize; the platform will end the run.\n")
	return b.String()
}
