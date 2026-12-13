package handler

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"veritysec/internal/database"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
)

type environmentObjectiveRequest struct {
	Title              string   `json:"title"`
	Description        string   `json:"description"`
	Status             string   `json:"status"`
	Priority           int      `json:"priority"`
	AcceptanceCriteria []string `json:"acceptance_criteria"`
	ConversationID     string   `json:"conversation_id"`
}

// CreateEnvironmentObjective POST /api/environments/:id/objectives
func (h *ProjectHandler) CreateEnvironmentObjective(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	var req environmentObjectiveRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	objective, err := h.db.CreateEnvironmentObjective(env.ID, database.CreateObjectiveInput{
		Title: req.Title, Description: req.Description, Status: req.Status, Priority: req.Priority,
		AcceptanceCriteria: req.AcceptanceCriteria, ConversationID: req.ConversationID,
	}, session.UserID)
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"objective": objective})
}

// ListEnvironmentObjectives GET /api/environments/:id/objectives
func (h *ProjectHandler) ListEnvironmentObjectives(c *gin.Context) {
	env, ok := h.environmentReadContext(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	objectives, err := h.db.ListEnvironmentObjectives(env.ID, c.Query("status"), limit)
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"objectives": objectives})
}

// GetEnvironmentObjective GET /api/environments/:id/objectives/:objectiveId
func (h *ProjectHandler) GetEnvironmentObjective(c *gin.Context) {
	env, ok := h.environmentReadContext(c)
	if !ok {
		return
	}
	objective, err := h.db.GetEnvironmentObjective(env.ID, c.Param("objectiveId"))
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"objective": objective})
}

type environmentObjectiveUpdateRequest struct {
	Status         string `json:"status"`
	Title          string `json:"title"`
	Description    string `json:"description"`
	Priority       *int   `json:"priority"`
	IfVersion      int    `json:"if_version"`
	ConversationID string `json:"conversation_id"`
}

// UpdateEnvironmentObjective PATCH /api/environments/:id/objectives/:objectiveId
func (h *ProjectHandler) UpdateEnvironmentObjective(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	var req environmentObjectiveUpdateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	objective, err := h.db.UpdateEnvironmentObjective(env.ID, c.Param("objectiveId"), req.Status, req.Title,
		req.Description, req.Priority, req.IfVersion, session.UserID, req.ConversationID)
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"objective": objective})
}

type environmentWorkItemRequest struct {
	ObjectiveID        string   `json:"objective_id"`
	ParentID           string   `json:"parent_id"`
	InvestigationID    string   `json:"investigation_id"`
	Title              string   `json:"title"`
	Description        string   `json:"description"`
	Kind               string   `json:"kind"`
	Priority           int      `json:"priority"`
	AcceptanceCriteria []string `json:"acceptance_criteria"`
	Dependencies       []string `json:"dependencies"`
	ConversationID     string   `json:"conversation_id"`
}

// CreateEnvironmentWorkItem POST /api/environments/:id/work-items
func (h *ProjectHandler) CreateEnvironmentWorkItem(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	var req environmentWorkItemRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	item, err := h.db.CreateEnvironmentWorkItem(env.ID, database.CreateWorkItemInput{
		ObjectiveID: req.ObjectiveID, ParentID: req.ParentID, InvestigationID: req.InvestigationID,
		Title: req.Title, Description: req.Description, Kind: req.Kind, Priority: req.Priority,
		AcceptanceCriteria: req.AcceptanceCriteria, Dependencies: req.Dependencies,
	}, session.UserID, req.ConversationID)
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"work_item": item})
}

// ListEnvironmentWorkItems GET /api/environments/:id/work-items
func (h *ProjectHandler) ListEnvironmentWorkItems(c *gin.Context) {
	env, session, ok := h.environmentReadSession(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	filter := database.WorkItemFilter{
		ObjectiveID:   strings.TrimSpace(c.Query("objective_id")),
		Kind:          strings.ToLower(strings.TrimSpace(c.Query("kind"))),
		ReadyOnly:     c.Query("ready") == "1" || c.Query("ready") == "true",
		IncludeClosed: c.Query("include_closed") == "1" || c.Query("include_closed") == "true",
		Limit:         limit,
	}
	for _, s := range strings.Split(c.Query("status"), ",") {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			filter.Status = append(filter.Status, s)
		}
	}
	items, err := h.db.ListEnvironmentWorkItems(env.ID, filter, session.UserID, c.Query("conversation_id"))
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"work_items": items})
}

// GetEnvironmentWorkItem GET /api/environments/:id/work-items/:workItemId
func (h *ProjectHandler) GetEnvironmentWorkItem(c *gin.Context) {
	env, ok := h.environmentReadContext(c)
	if !ok {
		return
	}
	item, err := h.db.GetEnvironmentWorkItem(env.ID, c.Param("workItemId"))
	if err != nil {
		writeWorkError(c, err)
		return
	}
	events, _ := h.db.ListEnvironmentWorkEvents(env.ID, item.ID, 100)
	c.JSON(http.StatusOK, gin.H{"work_item": item, "events": events})
}

type environmentWorkActionRequest struct {
	ConversationID string   `json:"conversation_id"`
	RunID          string   `json:"run_id"`
	LeaseSeconds   int      `json:"lease_seconds"`
	Reason         string   `json:"reason"`
	Result         string   `json:"result"`
	EvidenceIDs    []string `json:"evidence_ids"`
	Force          bool     `json:"force"`
}

func (h *ProjectHandler) workItemActionContext(c *gin.Context) (*database.Environment, security.Session, bool) {
	return h.capabilityManageContext(c)
}

// ClaimEnvironmentWorkItem POST /api/environments/:id/work-items/:workItemId/claim
func (h *ProjectHandler) ClaimEnvironmentWorkItem(c *gin.Context) {
	env, session, ok := h.workItemActionContext(c)
	if !ok {
		return
	}
	var req environmentWorkActionRequest
	_ = c.ShouldBindJSON(&req)
	item, err := h.db.ClaimEnvironmentWorkItem(env.ID, c.Param("workItemId"), session.UserID,
		req.ConversationID, req.RunID, time.Duration(req.LeaseSeconds)*time.Second)
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"work_item": item})
}

// HeartbeatEnvironmentWorkItem POST /api/environments/:id/work-items/:workItemId/heartbeat
func (h *ProjectHandler) HeartbeatEnvironmentWorkItem(c *gin.Context) {
	env, session, ok := h.workItemActionContext(c)
	if !ok {
		return
	}
	var req environmentWorkActionRequest
	_ = c.ShouldBindJSON(&req)
	item, err := h.db.HeartbeatEnvironmentWorkItem(env.ID, c.Param("workItemId"), session.UserID,
		req.ConversationID, time.Duration(req.LeaseSeconds)*time.Second)
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"work_item": item})
}

// ReleaseEnvironmentWorkItem POST /api/environments/:id/work-items/:workItemId/release
func (h *ProjectHandler) ReleaseEnvironmentWorkItem(c *gin.Context) {
	env, session, ok := h.workItemActionContext(c)
	if !ok {
		return
	}
	var req environmentWorkActionRequest
	_ = c.ShouldBindJSON(&req)
	item, err := h.db.ReleaseEnvironmentWorkItem(env.ID, c.Param("workItemId"), session.UserID, req.ConversationID, req.Reason)
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"work_item": item})
}

// CompleteEnvironmentWorkItem POST /api/environments/:id/work-items/:workItemId/complete
func (h *ProjectHandler) CompleteEnvironmentWorkItem(c *gin.Context) {
	env, session, ok := h.workItemActionContext(c)
	if !ok {
		return
	}
	var req environmentWorkActionRequest
	_ = c.ShouldBindJSON(&req)
	item, err := h.db.CompleteEnvironmentWorkItem(env.ID, c.Param("workItemId"), session.UserID,
		req.ConversationID, req.Result, req.EvidenceIDs)
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"work_item": item})
}

// BlockEnvironmentWorkItem POST /api/environments/:id/work-items/:workItemId/block
func (h *ProjectHandler) BlockEnvironmentWorkItem(c *gin.Context) {
	env, session, ok := h.workItemActionContext(c)
	if !ok {
		return
	}
	var req environmentWorkActionRequest
	_ = c.ShouldBindJSON(&req)
	item, err := h.db.BlockEnvironmentWorkItem(env.ID, c.Param("workItemId"), session.UserID, req.ConversationID, req.Reason)
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"work_item": item})
}

// UnblockEnvironmentWorkItem POST /api/environments/:id/work-items/:workItemId/unblock
func (h *ProjectHandler) UnblockEnvironmentWorkItem(c *gin.Context) {
	env, session, ok := h.workItemActionContext(c)
	if !ok {
		return
	}
	var req environmentWorkActionRequest
	_ = c.ShouldBindJSON(&req)
	item, err := h.db.UnblockEnvironmentWorkItem(env.ID, c.Param("workItemId"), session.UserID, req.ConversationID, req.Reason)
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"work_item": item})
}

// CancelEnvironmentWorkItem POST /api/environments/:id/work-items/:workItemId/cancel
func (h *ProjectHandler) CancelEnvironmentWorkItem(c *gin.Context) {
	env, session, ok := h.workItemActionContext(c)
	if !ok {
		return
	}
	var req environmentWorkActionRequest
	_ = c.ShouldBindJSON(&req)
	item, err := h.db.CancelEnvironmentWorkItem(env.ID, c.Param("workItemId"), session.UserID, req.ConversationID, req.Reason)
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"work_item": item})
}

// ListEnvironmentWorkEvents GET /api/environments/:id/work-events
func (h *ProjectHandler) ListEnvironmentWorkEvents(c *gin.Context) {
	env, ok := h.environmentReadContext(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	events, err := h.db.ListEnvironmentWorkEvents(env.ID, c.Query("work_item_id"), limit)
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"events": events})
}

// RetrieveEnvironmentContext GET /api/environments/:id/retrieve
func (h *ProjectHandler) RetrieveEnvironmentContext(c *gin.Context) {
	env, session, ok := h.environmentReadSession(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "20"))
	budget, _ := strconv.Atoi(c.DefaultQuery("token_budget", "2000"))
	opts := database.RetrievalOptions{
		Purpose:          c.Query("purpose"),
		Query:            c.Query("q"),
		Limit:            limit,
		TokenBudget:      budget,
		IncludeClosed:    c.Query("include_closed") == "1" || c.Query("include_closed") == "true",
		IncludeInferred:  c.Query("include_inferred") == "1" || c.Query("include_inferred") == "true",
		IncludeSensitive: c.Query("include_sensitive") == "1" || c.Query("include_sensitive") == "true",
	}
	if session, ok := security.CurrentSession(c); ok {
		opts.ActorScope = session.Scope
	}
	for _, k := range strings.Split(c.Query("kinds"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			opts.Kinds = append(opts.Kinds, k)
		}
	}
	if since := strings.TrimSpace(c.Query("since")); since != "" {
		t, err := time.Parse(time.RFC3339, since)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "since must be RFC3339"})
			return
		}
		opts.Since = t
	}
	pack, err := h.db.RetrieveEnvironmentContext(env.ID, opts, session.UserID, c.Query("conversation_id"))
	if err != nil {
		writeWorkError(c, err)
		return
	}
	c.JSON(http.StatusOK, pack)
}

func (h *ProjectHandler) environmentReadContext(c *gin.Context) (*database.Environment, bool) {
	env, _, ok := h.environmentReadSession(c)
	return env, ok
}

func (h *ProjectHandler) environmentReadSession(c *gin.Context) (*database.Environment, security.Session, bool) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return nil, session, false
	}
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return nil, session, false
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return nil, session, false
	}
	return env, session, true
}

func writeWorkError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, database.ErrWorkItemNotFound), errors.Is(err, database.ErrObjectiveNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, database.ErrWorkItemLeased), errors.Is(err, database.ErrWorkItemWrongClaimer),
		errors.Is(err, database.ErrWorkItemInvalidState), errors.Is(err, database.ErrWorkItemNotReady):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	}
}
