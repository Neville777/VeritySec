package handler

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"veritysec/internal/adaptive"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/investigation"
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
	if !h.authorized(c) {
		return
	}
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
	state := &investigation.State{InvestigationID: inv.ID, Objective: inv.Objective}
	for _, ch := range checks {
		state.Checks = append(state.Checks, investigation.Check{ID: ch.CheckID, Question: ch.Question, Required: ch.Required, Status: investigation.CheckStatus(ch.Status), Evidence: ch.Evidence})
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
		if execs, err := h.db.ListToolExecutionsByConversation(inv.ConversationID, 500); err == nil {
			for _, ex := range execs {
				outcome := "success"
				if ex.Status == "failed" || ex.Status == "blocked" {
					outcome = "failed"
				}
				state.Actions = append(state.Actions, investigation.ActionRecord{
					ID:      ex.ID,
					Name:    ex.ToolName,
					Outcome: outcome,
				})
			}
		}
	}
	// Bound the evaluator call so a slow or hung model cannot hold the HTTP request open.
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	assessment, err := h.controller.Evaluator.EvaluateProgress(ctx, state)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = h.db.AppendInvestigationEvent(&database.InvestigationEvent{InvestigationID: inv.ID, Type: "ProgressEvaluated", Source: "platform",
		PayloadJSON: fmt.Sprintf(`{"progress":%q,"recommended_action":%q}`, assessment.Progress, assessment.RecommendedAction)})
	c.JSON(http.StatusOK, assessment)
}

// InvestigationHandler exposes the platform-owned investigation controller.
type InvestigationHandler struct {
	db         *database.DB
	controller *adaptive.DefaultController
}

func NewInvestigationHandler(db *database.DB, cfg *config.OpenAIConfig, logger *zap.Logger) *InvestigationHandler {
	return &InvestigationHandler{
		db:         db,
		controller: adaptive.NewController(cfg, logger),
	}
}

func (h *InvestigationHandler) authorized(c *gin.Context) bool {
	s, ok := security.CurrentSession(c)
	if !ok || !s.Permissions["project:write"] {
		c.JSON(http.StatusForbidden, gin.H{"error": "project:write is required"})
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
