package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"veritysec/internal/artifactstream"
	"veritysec/internal/attackchain"
	"veritysec/internal/database"
	"veritysec/internal/project"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

const maxProjectDescriptionRunes = 4000

func clampProjectDescription(s string) string {
	r := []rune(s)
	if len(r) <= maxProjectDescriptionRunes {
		return s
	}
	return string(r[:maxProjectDescriptionRunes])
}

// NewProjectHandler creates the project management handler.
type ProjectHandler struct {
	db        *database.DB
	logger    *zap.Logger
	artifacts interface {
		Open(*database.EnvironmentArtifact) (*artifactstream.Content, error)
		Verify(*database.EnvironmentArtifact) (*artifactstream.Content, string, int64, error)
		OpenChunk(*database.EnvironmentArtifact, *database.EnvironmentArtifactChunk) (*artifactstream.Content, error)
	}
}

// updateProjectRequest partial update: omitted fields are left unchanged; pass null or "" to clear string fields.
func NewProjectHandler(db *database.DB, logger *zap.Logger) *ProjectHandler {
	return &ProjectHandler{db: db, logger: logger}
}

type createProjectRequest struct {
	Name        string `json:"name" binding:"required"`
	Description string `json:"description"`
	ScopeJSON   string `json:"scope_json"`
	Status      string `json:"status"`
}

// Failed to create project
type updateProjectRequest struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	ScopeJSON   *string `json:"scope_json"`
	Status      *string `json:"status"`
	Pinned      *bool   `json:"pinned"`
}

// CreateProject POST /api/projects
func (h *ProjectHandler) CreateProject(c *gin.Context) {
	var req createProjectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	p := &database.Project{
		Name:        strings.TrimSpace(req.Name),
		Description: clampProjectDescription(req.Description),
		ScopeJSON:   req.ScopeJSON,
		Status:      strings.TrimSpace(req.Status),
	}
	created, err := h.db.CreateProject(p)
	if err != nil {
		h.logger.Error("Failed to get the project dashboard summary", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if session, ok := security.CurrentSession(c); ok {
		_ = h.db.SetResourceOwner("project", created.ID, session.UserID)
		_ = h.db.AssignResourceToUser(session.UserID, "project", created.ID)
	}
	c.JSON(http.StatusOK, created)
}

// GetDashboardSummary GET /api/projects/dashboard-summary
func (h *ProjectHandler) GetDashboardSummary(c *gin.Context) {
	limit, _ := strconv.Atoi(strings.TrimSpace(c.DefaultQuery("fact_limit", "5")))
	if limit <= 0 {
		limit = 5
	}
	if limit > 50 {
		limit = 50
	}
	session, _ := security.CurrentSession(c)
	summary, err := h.db.GetProjectDashboardSummaryForAccess(limit, session.UserID, session.Scope)
	if err != nil {
		h.logger.Error("Not found", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if summary.RecentFacts == nil {
		summary.RecentFacts = []database.ProjectDashboardFact{}
	}
	c.JSON(http.StatusOK, summary)
}

// ListProjects GET /api/projects
func (h *ProjectHandler) ListProjects(c *gin.Context) {
	status := c.Query("status")
	search := c.Query("search")
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	session, _ := security.CurrentSession(c)
	list, err := h.db.ListProjectsForAccess(status, search, limit, offset, session.UserID, session.Scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if list == nil {
		list = []*database.Project{}
	}
	total, err := h.db.CountProjectsForAccess(status, search, session.UserID, session.Scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"projects": list,
		"total":    total,
		"limit":    limit,
		"offset":   offset,
	})
}

// GetProjectStats GET /api/projects/:id/stats
func (h *ProjectHandler) GetProjectStats(c *gin.Context) {
	stats, err := project.GetProjectStats(h.db, c.Param("id"))
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			c.JSON(http.StatusNotFound, gin.H{"error": "Project not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, stats)
}

// ListProjectConversations GET /api/projects/:id/conversations
func (h *ProjectHandler) ListProjectConversations(c *gin.Context) {
	projectID := c.Param("id")
	if _, err := h.db.GetProject(projectID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Project not found"})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	list, err := h.db.ListConversationsByProjectID(projectID, limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if list == nil {
		list = []*database.Conversation{}
	}
	total, _ := h.db.CountConversationsByProjectID(projectID)
	c.JSON(http.StatusOK, gin.H{
		"conversations": list,
		"total":         total,
		"limit":         limit,
		"offset":        offset,
	})
}

// GetProject GET /api/projects/:id
func (h *ProjectHandler) GetProject(c *gin.Context) {
	p, err := h.db.GetProject(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Project not found"})
		return
	}
	c.JSON(http.StatusOK, p)
}

// UpdateProject PUT /api/projects/:id
func (h *ProjectHandler) UpdateProject(c *gin.Context) {
	id := c.Param("id")
	p, err := h.db.GetProject(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Project not found"})
		return
	}
	var req updateProjectRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Name != nil {
		s := strings.TrimSpace(*req.Name)
		if s == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Project name cannot be empty"})
			return
		}
		p.Name = s
	}
	if req.Description != nil {
		p.Description = clampProjectDescription(*req.Description)
	}
	if req.ScopeJSON != nil {
		p.ScopeJSON = *req.ScopeJSON
	}
	if req.Status != nil {
		if s := strings.TrimSpace(*req.Status); s != "" {
			p.Status = s
		}
	}
	if req.Pinned != nil {
		p.Pinned = *req.Pinned
	}
	if err := h.db.UpdateProject(p); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, p)
}

// DeleteProject DELETE /api/projects/:id
func (h *ProjectHandler) DeleteProject(c *gin.Context) {
	if err := h.db.DeleteProject(c.Param("id")); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

type factLinkRequest struct {
	From       string `json:"from"`
	Type       string `json:"type"`
	Confidence string `json:"confidence,omitempty"`
}

type upsertFactRequest struct {
	FactKey                string            `json:"fact_key" binding:"required"`
	Category               string            `json:"category"`
	Summary                string            `json:"summary" binding:"required"`
	Body                   string            `json:"body"`
	Confidence             string            `json:"confidence"`
	Pinned                 bool              `json:"pinned"`
	RelatedVulnerabilityID string            `json:"related_vulnerability_id"`
	Links                  []factLinkRequest `json:"links"`
	LinksText              *string           `json:"links_text"`
}

// updateFactRequest partially updates a fact; omitted pointer fields are left unchanged, and "" in the body clears them (still goes through the merge logic in Upsert).
type updateFactRequest struct {
	FactKey                *string            `json:"fact_key"`
	Category               *string            `json:"category"`
	Summary                *string            `json:"summary"`
	Body                   *string            `json:"body"`
	Confidence             *string            `json:"confidence"`
	Pinned                 *bool              `json:"pinned"`
	RelatedVulnerabilityID *string            `json:"related_vulnerability_id"`
	ClearBody              bool               `json:"clear_body"`
	Links                  *[]factLinkRequest `json:"links"`
	LinksText              *string            `json:"links_text"`
}

func factLinksFromRequest(links []factLinkRequest, linksText *string) (*project.ParsedFactLinks, error) {
	if len(links) > 0 {
		parsed := &project.ParsedFactLinks{}
		for i, l := range links {
			from := strings.TrimSpace(l.From)
			edgeType := strings.TrimSpace(l.Type)
			if from == "" {
				return nil, fmt.Errorf("links[%d] must contain from", i)
			}
			if edgeType == "" {
				return nil, fmt.Errorf("links[%d] must contain type", i)
			}
			parsed.Incoming = append(parsed.Incoming, database.ProjectFactEdgeFromInput{
				From: from, Type: edgeType, Confidence: strings.TrimSpace(l.Confidence),
			})
		}
		return parsed, nil
	}
	if linksText != nil {
		in, err := project.ParseFactLinksText(*linksText)
		if err != nil {
			return nil, err
		}
		return &project.ParsedFactLinks{Incoming: in}, nil
	}
	return &project.ParsedFactLinks{Incoming: []database.ProjectFactEdgeFromInput{}}, nil
}

type factWithLinksResponse struct {
	*database.ProjectFact
	OutgoingLinks []*database.ProjectFactEdge `json:"outgoing_links,omitempty"`
	IncomingLinks []*database.ProjectFactEdge `json:"incoming_links,omitempty"`
	LinkCounts    *project.LinkCounts         `json:"link_counts,omitempty"`
}

func (h *ProjectHandler) applyFactLinksAfterUpsert(projectID string, fact *database.ProjectFact, links []factLinkRequest, linksText *string, explicitLinks, parseBody bool) error {
	if explicitLinks {
		parsed, err := factLinksFromRequest(links, linksText)
		if err != nil {
			return err
		}
		return project.PersistFactLinksFromParsed(h.db, projectID, fact.FactKey, fact.SourceConversationID, parsed, true)
	}
	if parseBody {
		inputs := project.ParseLinksFromBody(fact.Body)
		if inputs == nil {
			return nil
		}
		return project.PersistFactIncomingLinks(h.db, projectID, fact.FactKey, inputs, true)
	}
	return nil
}

func (h *ProjectHandler) factResponseWithLinks(projectID string, f *database.ProjectFact, includeLinks bool) interface{} {
	if !includeLinks || f == nil {
		return f
	}
	out, _ := h.db.ListOutgoingProjectFactEdges(projectID, f.FactKey)
	in, _ := h.db.ListIncomingProjectFactEdges(projectID, f.FactKey)
	return &factWithLinksResponse{
		ProjectFact:   f,
		OutgoingLinks: out,
		IncomingLinks: in,
	}
}

// ListFacts GET /api/projects/:id/facts (the fact_key query parameter returns a single fact's details)
func (h *ProjectHandler) ListFacts(c *gin.Context) {
	projectID := c.Param("id")
	if key := strings.TrimSpace(c.Query("fact_key")); key != "" {
		f, err := h.db.GetProjectFactByKey(projectID, key)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		includeLinks := c.Query("include_links") == "1" || c.Query("include_links") == "true"
		c.JSON(http.StatusOK, h.factResponseWithLinks(projectID, f, includeLinks))
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	filter := database.ProjectFactListFilter{
		Category:               c.Query("category"),
		Confidence:             c.Query("confidence"),
		Search:                 c.Query("search"),
		RelatedVulnerabilityID: c.Query("related_vulnerability_id"),
	}
	if c.Query("exclude_deprecated") == "1" || c.Query("exclude_deprecated") == "true" {
		filter.ExcludeDeprecated = true
	}
	list, err := h.db.ListProjectFacts(projectID, filter, limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if list == nil {
		list = []*database.ProjectFact{}
	}
	if sparseOnly := c.Query("sparse_only"); sparseOnly == "1" || sparseOnly == "true" {
		filtered := make([]*database.ProjectFact, 0, len(list))
		for _, f := range list {
			if project.IsSparseFactBody(f.Category, f.FactKey, f.Body) {
				filtered = append(filtered, f)
			}
		}
		list = filtered
	}
	includeLinkCounts := c.Query("include_link_counts") == "1" || c.Query("include_link_counts") == "true"
	if !includeLinkCounts {
		c.JSON(http.StatusOK, list)
		return
	}
	counts, err := project.LoadProjectFactLinkCounts(h.db, projectID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	out := make([]factWithLinksResponse, 0, len(list))
	for _, f := range list {
		item := factWithLinksResponse{ProjectFact: f}
		if c, ok := counts[f.FactKey]; ok {
			cc := c
			item.LinkCounts = &cc
		}
		out = append(out, item)
	}
	c.JSON(http.StatusOK, out)
}

// GetFactGraph GET /api/projects/:id/fact-graph?view=path|full
func (h *ProjectHandler) GetFactGraph(c *gin.Context) {
	projectID := c.Param("id")
	if _, err := h.db.GetProject(projectID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Project not found"})
		return
	}
	view := c.DefaultQuery("view", "path")
	excludeDeprecated := true
	if v := c.Query("exclude_deprecated"); v == "0" || v == "false" {
		excludeDeprecated = false
	}
	graph, err := project.BuildProjectFactGraph(h.db, projectID, view, excludeDeprecated)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if graph.Nodes == nil {
		graph.Nodes = []database.ProjectFactGraphNode{}
	}
	if graph.Edges == nil {
		graph.Edges = []database.ProjectFactGraphEdge{}
	}
	c.JSON(http.StatusOK, graph)
}

// note/context-* is written exclusively by the compression flow; manual edits would make the target conversation treat it as the current working record.
const reservedContextCheckpointError = "note/context-* is a system continuation record and cannot be created or rewritten from the console; use a separate fact_key for shared project facts"

// CreateFact POST /api/projects/:id/facts
func (h *ProjectHandler) CreateFact(c *gin.Context) {
	var req upsertFactRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if database.IsContextCheckpointKey(req.FactKey) {
		c.JSON(http.StatusBadRequest, gin.H{"error": reservedContextCheckpointError})
		return
	}
	projectID := c.Param("id")
	f := &database.ProjectFact{
		ProjectID:              projectID,
		FactKey:                req.FactKey,
		Category:               req.Category,
		Summary:                req.Summary,
		Body:                   req.Body,
		Confidence:             req.Confidence,
		Pinned:                 req.Pinned,
		RelatedVulnerabilityID: req.RelatedVulnerabilityID,
	}
	created, err := h.db.UpsertProjectFact(f)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	explicitLinks := req.Links != nil || req.LinksText != nil
	if err := h.applyFactLinksAfterUpsert(projectID, created, req.Links, req.LinksText, explicitLinks, !explicitLinks); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	created, _ = h.db.GetProjectFactByKey(projectID, created.FactKey)
	c.JSON(http.StatusOK, h.factResponseWithLinks(projectID, created, true))
}

// UpdateFact PUT /api/projects/:id/facts/:factId
func (h *ProjectHandler) UpdateFact(c *gin.Context) {
	projectID := c.Param("id")
	existing, err := h.db.GetProjectFact(c.Param("factId"))
	if err != nil || existing.ProjectID != projectID {
		c.JSON(http.StatusNotFound, gin.H{"error": "Fact not found"})
		return
	}
	oldFactKey := existing.FactKey
	if database.IsContextCheckpointKey(oldFactKey) {
		c.JSON(http.StatusBadRequest, gin.H{"error": reservedContextCheckpointError})
		return
	}
	var req updateFactRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.FactKey != nil {
		if k := strings.TrimSpace(*req.FactKey); k != "" {
			if database.IsContextCheckpointKey(k) {
				c.JSON(http.StatusBadRequest, gin.H{"error": reservedContextCheckpointError})
				return
			}
			existing.FactKey = k
		}
	}
	if req.Category != nil && strings.TrimSpace(*req.Category) != "" {
		existing.Category = *req.Category
	}
	if req.Summary != nil && strings.TrimSpace(*req.Summary) != "" {
		existing.Summary = *req.Summary
	}
	if req.ClearBody {
		existing.Body = ""
	} else if req.Body != nil {
		existing.Body = *req.Body
	}
	if req.Confidence != nil && strings.TrimSpace(*req.Confidence) != "" {
		existing.Confidence = *req.Confidence
	}
	if req.Pinned != nil {
		existing.Pinned = *req.Pinned
	}
	if req.RelatedVulnerabilityID != nil {
		existing.RelatedVulnerabilityID = *req.RelatedVulnerabilityID
	}
	updated, err := h.db.UpsertProjectFact(existing)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if oldFactKey != updated.FactKey {
		if err := h.db.RenameProjectFactKeyEdges(projectID, oldFactKey, updated.FactKey); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	if req.Links != nil || req.LinksText != nil {
		var links []factLinkRequest
		if req.Links != nil {
			links = *req.Links
		}
		if err := h.applyFactLinksAfterUpsert(projectID, updated, links, req.LinksText, true, false); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	} else if req.ClearBody || req.Body != nil {
		if err := h.applyFactLinksAfterUpsert(projectID, updated, nil, nil, false, true); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	updated, _ = h.db.GetProjectFactByKey(projectID, updated.FactKey)
	c.JSON(http.StatusOK, h.factResponseWithLinks(projectID, updated, true))
}

// DeleteFact DELETE /api/projects/:id/facts/:factId
func (h *ProjectHandler) DeleteFact(c *gin.Context) {
	existing, err := h.db.GetProjectFact(c.Param("factId"))
	if err != nil || existing.ProjectID != c.Param("id") {
		c.JSON(http.StatusNotFound, gin.H{"error": "Fact not found"})
		return
	}
	if err := h.db.DeleteProjectFact(existing.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

type deprecateFactRequest struct {
	FactKey string `json:"fact_key" binding:"required"`
}

// DeprecateFact POST /api/projects/:id/facts/deprecate
func (h *ProjectHandler) DeprecateFact(c *gin.Context) {
	var req deprecateFactRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := h.db.DeprecateProjectFact(c.Param("id"), req.FactKey); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

type restoreFactRequest struct {
	FactKey    string `json:"fact_key" binding:"required"`
	Confidence string `json:"confidence"` // Optional: confirmed | tentative; default tentative
}

// RestoreFact POST /api/projects/:id/facts/restore
func (h *ProjectHandler) RestoreFact(c *gin.Context) {
	var req restoreFactRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := h.db.RestoreProjectFact(c.Param("id"), req.FactKey, req.Confidence); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

type createFactEdgeRequest struct {
	SourceFactKey string `json:"source_fact_key" binding:"required"`
	TargetFactKey string `json:"target_fact_key" binding:"required"`
	EdgeType      string `json:"edge_type" binding:"required"`
	Confidence    string `json:"confidence"`
}

// ListFactEdges GET /api/projects/:id/fact-edges
func (h *ProjectHandler) ListFactEdges(c *gin.Context) {
	projectID := c.Param("id")
	edges, err := h.db.ListProjectFactEdgesByProject(projectID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if edges == nil {
		edges = []*database.ProjectFactEdge{}
	}
	c.JSON(http.StatusOK, edges)
}

// CreateFactEdge POST /api/projects/:id/fact-edges
func (h *ProjectHandler) CreateFactEdge(c *gin.Context) {
	projectID := c.Param("id")
	var req createFactEdgeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	edge, err := h.db.AddProjectFactEdge(projectID, database.ProjectFactEdgeInput{
		To:         req.TargetFactKey,
		Type:       req.EdgeType,
		Confidence: req.Confidence,
	}, req.SourceFactKey, "")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if f, err := h.db.GetProjectFactByKey(projectID, req.TargetFactKey); err == nil {
		in, _ := h.db.ListIncomingProjectFactEdges(projectID, req.TargetFactKey)
		f.Body = project.SyncBodyLinksSection(f.Body, in)
		_, _ = h.db.UpsertProjectFact(f)
	}
	c.JSON(http.StatusOK, edge)
}

// DeleteFactEdge DELETE /api/projects/:id/fact-edges/:edgeId
func (h *ProjectHandler) DeleteFactEdge(c *gin.Context) {
	projectID := c.Param("id")
	edgeID := c.Param("edgeId")
	edge, err := h.db.GetProjectFactEdge(edgeID)
	if err != nil || edge.ProjectID != projectID {
		c.JSON(http.StatusNotFound, gin.H{"error": "Edge not found"})
		return
	}
	if err := h.db.DeleteProjectFactEdge(edgeID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if f, err := h.db.GetProjectFactByKey(projectID, edge.TargetFactKey); err == nil {
		in, _ := h.db.ListIncomingProjectFactEdges(projectID, edge.TargetFactKey)
		f.Body = project.SyncBodyLinksSection(f.Body, in)
		_, _ = h.db.UpsertProjectFact(f)
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

// PromoteAttackChain POST /api/projects/:id/promote-attack-chain/:conversationId
func (h *ProjectHandler) PromoteAttackChain(c *gin.Context) {
	projectID := c.Param("id")
	conversationID := c.Param("conversationId")
	session, ok := security.CurrentSession(c)
	if !ok || !h.db.UserCanAccessResource(session.UserID, session.Scope, "project", projectID) ||
		!h.db.UserCanAccessResource(session.UserID, session.Scope, "conversation", conversationID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "no permission to access the target project or source conversation"})
		return
	}
	result, err := attackchain.PromoteToProject(h.db, projectID, conversationID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}

// environmentAccessCheck verifies the caller may read an environment through
// ownership, membership, a linked project, or an attached conversation.
func (h *ProjectHandler) environmentAccessCheck(c *gin.Context, env *database.Environment) (bool, string) {
	session, ok := security.CurrentSession(c)
	if !ok {
		return false, "not authenticated"
	}
	if h.db.EnvironmentAccessibleBy(env.ID, session.UserID, session.Scope) {
		return true, ""
	}
	return false, "no access to this environment"
}

// environmentManageCheck verifies the caller may change attachments. Reading an
// environment is not the same as being allowed to bind or unbind conversations.
func (h *ProjectHandler) environmentManageCheck(c *gin.Context, env *database.Environment) (bool, string) {
	session, ok := security.CurrentSession(c)
	if !ok {
		return false, "not authenticated"
	}
	if h.db.UserCanManageEnvironment(env.ID, session.UserID, session.Scope) {
		return true, ""
	}
	return false, "environment membership does not allow changes"
}

// GetEnvironment GET /api/environments/:id
func (h *ProjectHandler) GetEnvironment(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if ok, reason := h.environmentAccessCheck(c, env); !ok {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	c.JSON(http.StatusOK, env)
}

// GetEnvironmentSummary GET /api/environments/:id/summary
// Five-domain summary: system, knowledge, work, capabilities, governance.
func (h *ProjectHandler) GetEnvironmentSummary(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if ok, reason := h.environmentAccessCheck(c, env); !ok {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	summary, err := h.db.GetEnvironmentSummary(env.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, summary)
}

// ListEnvironments GET /api/environments
func (h *ProjectHandler) ListEnvironments(c *gin.Context) {
	status := c.DefaultQuery("status", "active")
	session, sessionOK := security.CurrentSession(c)
	if !sessionOK {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	envs, err := h.db.ListEnvironmentsForUser(status, session.UserID, session.Scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"environments": envs})
}

// ResolveEnvironmentForConversation GET /api/environments/for-conversation/:conversationId
// Returns the environment this conversation works within — the project's shared
// environment when bound, or the conversation's auto-provisioned environment when not.
// This is the endpoint a chat session calls: it guarantees every chat, including
// project-less ones, has durable state to accumulate into.
func (h *ProjectHandler) ResolveEnvironmentForConversation(c *gin.Context) {
	convID := c.Param("id")
	session, ok := security.CurrentSession(c)
	if !ok || !h.db.UserCanAccessResource(session.UserID, session.Scope, "conversation", convID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "no access to this conversation"})
		return
	}
	env, err := h.db.ResolveEnvironmentForConversation(convID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"environment": env})
}

// CreateEnvironment POST /api/environments
// Creates an environment that exists independently of any project or conversation.
func (h *ProjectHandler) CreateEnvironment(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	env, err := h.db.CreateEnvironment(session.UserID, req.Name, req.Description)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, env)
}

// AttachEnvironmentConversation POST /api/environments/:id/conversations
// Explicitly attaches a conversation (including one created after the original
// chat ended) to an existing environment.
func (h *ProjectHandler) AttachEnvironmentConversation(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	var req struct {
		ConversationID string `json:"conversation_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.ConversationID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "conversation_id is required"})
		return
	}
	if !h.db.UserCanAccessResource(session.UserID, session.Scope, "conversation", req.ConversationID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "no access to this conversation"})
		return
	}
	attachment, err := h.db.AttachConversationToEnvironment(req.ConversationID, env.ID, session.UserID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"attachment": attachment, "environment": env})
}

// LinkEnvironmentProject POST /api/environments/:id/projects
// Associates an existing project with an existing environment so accumulated
// artifacts and work remain in one environment.
func (h *ProjectHandler) LinkEnvironmentProject(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	var req struct {
		ProjectID string `json:"project_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.ProjectID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "project_id is required"})
		return
	}
	projectID := strings.TrimSpace(req.ProjectID)
	if !h.db.UserCanAccessResource(session.UserID, session.ScopeFor("project:write"), "project", projectID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "no access to the target project"})
		return
	}
	if err := h.db.LinkProjectToEnvironment(env.ID, projectID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updated, err := h.db.GetEnvironment(env.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"environment": updated})
}

// DetachEnvironmentConversation DELETE /api/environments/:id/conversations/:conversationId
func (h *ProjectHandler) DetachEnvironmentConversation(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	conversationID := c.Param("conversationId")
	if err := h.db.DetachConversationFromEnvironment(conversationID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"detached": true, "conversation_id": conversationID, "environment_id": env.ID})
}

// ListEnvironmentConversations GET /api/environments/:id/conversations
func (h *ProjectHandler) ListEnvironmentConversations(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	activeOnly := c.DefaultQuery("active", "true") != "false"
	conversations, err := h.db.ListEnvironmentConversations(env.ID, activeOnly)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"conversations": conversations})
}

// ListEnvironmentInvestigations GET /api/environments/:id/investigations
// This is the resume path: a new conversation can discover work established by
// earlier conversations in the same environment.
func (h *ProjectHandler) ListEnvironmentInvestigations(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	investigations, err := h.db.ListEnvironmentInvestigations(env.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"investigations": investigations})
}

// ResumeEnvironmentInvestigation POST /api/environments/:id/investigations/:investigationId/resume
// Binds another conversation to an existing investigation so a different model
// can continue from the durable checklist, evidence and execution history.
func (h *ProjectHandler) ResumeEnvironmentInvestigation(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	var req struct {
		ConversationID string `json:"conversation_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.ConversationID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "conversation_id is required"})
		return
	}
	if !h.db.UserCanAccessResource(session.UserID, session.ScopeFor("project:write"), "conversation", req.ConversationID) {
		c.JSON(http.StatusForbidden, gin.H{"error": "no access to this conversation"})
		return
	}
	inv, err := h.db.ResumeInvestigationForConversation(env.ID, c.Param("investigationId"), req.ConversationID, session.UserID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"investigation": inv, "conversation_id": req.ConversationID, "environment_id": env.ID})
}

// ListEnvironmentActivity GET /api/environments/:id/activity
// Durable execution history: what agents attempted, with what tool, and whether
// it succeeded, reconstructed independently of any conversation transcript.
func (h *ProjectHandler) ListEnvironmentActivity(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	activity, err := h.db.ListEnvironmentActivity(env.ID, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"items": activity})
}

// ListEnvironmentMembers GET /api/environments/:id/members
func (h *ProjectHandler) ListEnvironmentMembers(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	members, err := h.db.ListEnvironmentMembers(env.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"members": members})
}

type environmentMemberRequest struct {
	UserID string `json:"user_id"`
	Role   string `json:"role"`
}

// AddEnvironmentMember POST /api/environments/:id/members
func (h *ProjectHandler) AddEnvironmentMember(c *gin.Context) {
	var req environmentMemberRequest
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.UserID) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "user_id is required"})
		return
	}
	h.setEnvironmentMember(c, req.UserID, req.Role)
}

// UpdateEnvironmentMember PUT /api/environments/:id/members/:userId
func (h *ProjectHandler) UpdateEnvironmentMember(c *gin.Context) {
	var req environmentMemberRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.setEnvironmentMember(c, c.Param("userId"), req.Role)
}

func (h *ProjectHandler) setEnvironmentMember(c *gin.Context, userID, role string) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	if strings.EqualFold(strings.TrimSpace(role), "owner") && !h.canGrantEnvironmentOwner(c, session.UserID, env) {
		c.JSON(http.StatusForbidden, gin.H{"error": "only the environment owner or an admin can grant the owner role"})
		return
	}
	member, err := h.db.SetEnvironmentMemberRole(env.ID, userID, role)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if h.logger != nil {
		h.logger.Info("environment membership changed", zap.String("environment_id", env.ID), zap.String("user_id", member.UserID), zap.String("role", member.Role), zap.String("changed_by", session.UserID))
	}
	_ = h.db.AppendEnvironmentAudit(env.ID, session.UserID, "membership.changed", member.UserID, fmt.Sprintf(`{"role":%q}`, member.Role))
	c.JSON(http.StatusOK, gin.H{"member": member})
}

func (h *ProjectHandler) canGrantEnvironmentOwner(c *gin.Context, userID string, env *database.Environment) bool {
	if env.OwnerID == userID || h.db.EnvironmentRole(env.ID, userID) == "owner" {
		return true
	}
	if session, ok := security.CurrentSession(c); ok && session.Scope == database.RBACScopeAll {
		return true
	}
	return false
}

// RemoveEnvironmentMember DELETE /api/environments/:id/members/:userId
func (h *ProjectHandler) RemoveEnvironmentMember(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	userID := c.Param("userId")
	if err := h.db.RemoveEnvironmentMember(env.ID, userID); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if h.logger != nil {
		h.logger.Info("environment membership revoked", zap.String("environment_id", env.ID), zap.String("user_id", userID), zap.String("changed_by", session.UserID))
	}
	_ = h.db.AppendEnvironmentAudit(env.ID, session.UserID, "membership.revoked", userID, "{}")
	c.JSON(http.StatusOK, gin.H{"removed": true, "user_id": userID})
}

// GetEnvironmentPolicy GET /api/environments/:id/policy
func (h *ProjectHandler) GetEnvironmentPolicy(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	policy, err := h.db.GetEnvironmentPolicy(env.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": policy})
}

type environmentPolicyRequest struct {
	RunTokenBudget          *int     `json:"run_token_budget"`
	BudgetTokensTotal       *int     `json:"budget_tokens_total"`
	MaxConcurrentExecutions *int     `json:"max_concurrent_executions"`
	ApprovalMode            string   `json:"approval_mode"`
	AllowedTools            []string `json:"allowed_tools"`
	IfVersion               *int     `json:"if_version"`
}

// UpdateEnvironmentPolicy PUT /api/environments/:id/policy
func (h *ProjectHandler) UpdateEnvironmentPolicy(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	var req environmentPolicyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	policy, err := h.db.GetEnvironmentPolicy(env.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if req.RunTokenBudget != nil {
		policy.RunTokenBudget = *req.RunTokenBudget
	}
	if req.BudgetTokensTotal != nil {
		policy.BudgetTokensTotal = *req.BudgetTokensTotal
	}
	if req.MaxConcurrentExecutions != nil {
		policy.MaxConcurrentExecutions = *req.MaxConcurrentExecutions
	}
	if req.ApprovalMode != "" {
		policy.ApprovalMode = req.ApprovalMode
	}
	if req.AllowedTools != nil {
		policy.AllowedTools = req.AllowedTools
	}
	expected := -1
	if req.IfVersion != nil {
		expected = *req.IfVersion
	}
	updated, err := h.db.UpdateEnvironmentPolicy(policy, session.UserID, expected)
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": updated})
}

// ListEnvironmentCapabilities GET /api/environments/:id/capabilities
func (h *ProjectHandler) ListEnvironmentCapabilities(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "200"))
	capabilities, err := h.db.ListEnvironmentCapabilities(env.ID, c.Query("status"), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"capabilities": capabilities})
}

type environmentCapabilityRequest struct {
	Status string `json:"status"`
	Trust  string `json:"trust"`
	Note   string `json:"note"`
}

// UpdateEnvironmentCapability PUT /api/environments/:id/capabilities/:tool
func (h *ProjectHandler) UpdateEnvironmentCapability(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	var req environmentCapabilityRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	capability, err := h.db.SetEnvironmentCapability(env.ID, c.Param("tool"), req.Status, req.Trust, req.Note, session.UserID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"capability": capability})
}

type environmentCapabilityDiscoverRequest struct {
	ToolName              string   `json:"tool_name"`
	Source                string   `json:"source"`
	Implementation        string   `json:"implementation"`
	ImplementationVersion string   `json:"implementation_version"`
	ManifestHash          string   `json:"manifest_hash"`
	Dependencies          []string `json:"dependencies"`
}

// DiscoverEnvironmentCapability POST /api/environments/:id/capabilities
func (h *ProjectHandler) DiscoverEnvironmentCapability(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	var req environmentCapabilityDiscoverRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	capability, err := h.db.DiscoverEnvironmentCapability(env.ID, req.ToolName, req.Source, req.Implementation,
		req.ImplementationVersion, req.ManifestHash, req.Dependencies, session.UserID)
	if err != nil {
		writeCapabilityError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"capability": capability})
}

type environmentCapabilityInstallRequest struct {
	ManifestHash string `json:"manifest_hash"`
}

// InstallEnvironmentCapability POST /api/environments/:id/capabilities/:tool/install
func (h *ProjectHandler) InstallEnvironmentCapability(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	var req environmentCapabilityInstallRequest
	_ = c.ShouldBindJSON(&req)
	capability, err := h.db.InstallEnvironmentCapability(env.ID, c.Param("tool"), req.ManifestHash, session.UserID)
	if err != nil {
		writeCapabilityError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"capability": capability})
}

type environmentCapabilityValidationRequest struct {
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// ValidateEnvironmentCapability POST /api/environments/:id/capabilities/:tool/validate
// An empty body (or "begin": true) starts validation; a body with the passed
// field records the outcome.
func (h *ProjectHandler) ValidateEnvironmentCapability(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	var raw map[string]json.RawMessage
	_ = c.ShouldBindJSON(&raw)
	if _, hasOutcome := raw["passed"]; !hasOutcome {
		capability, err := h.db.BeginEnvironmentCapabilityValidation(env.ID, c.Param("tool"), session.UserID)
		if err != nil {
			writeCapabilityError(c, err)
			return
		}
		c.JSON(http.StatusOK, gin.H{"capability": capability})
		return
	}
	var req environmentCapabilityValidationRequest
	if err := json.Unmarshal(raw["passed"], &req.Passed); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "passed must be a boolean"})
		return
	}
	if detail, ok := raw["detail"]; ok {
		_ = json.Unmarshal(detail, &req.Detail)
	}
	capability, err := h.db.RecordEnvironmentCapabilityValidation(env.ID, c.Param("tool"), req.Passed, req.Detail, session.UserID)
	if err != nil {
		writeCapabilityError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"capability": capability})
}

// PromoteEnvironmentCapability POST /api/environments/:id/capabilities/:tool/promote
func (h *ProjectHandler) PromoteEnvironmentCapability(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	capability, err := h.db.PromoteEnvironmentCapability(env.ID, c.Param("tool"), session.UserID)
	if err != nil {
		writeCapabilityError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"capability": capability})
}

type environmentCapabilityNoteRequest struct {
	Note   string `json:"note"`
	Reason string `json:"reason"`
}

// ApproveEnvironmentCapability POST /api/environments/:id/capabilities/:tool/approve
func (h *ProjectHandler) ApproveEnvironmentCapability(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	var req environmentCapabilityNoteRequest
	_ = c.ShouldBindJSON(&req)
	capability, err := h.db.ApproveEnvironmentCapability(env.ID, c.Param("tool"), req.Note, session.UserID)
	if err != nil {
		writeCapabilityError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"capability": capability})
}

// ActivateEnvironmentCapability POST /api/environments/:id/capabilities/:tool/activate
func (h *ProjectHandler) ActivateEnvironmentCapability(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	capability, err := h.db.ActivateEnvironmentCapability(env.ID, c.Param("tool"), session.UserID)
	if err != nil {
		writeCapabilityError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"capability": capability})
}

// QuarantineEnvironmentCapability POST /api/environments/:id/capabilities/:tool/quarantine
func (h *ProjectHandler) QuarantineEnvironmentCapability(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	var req environmentCapabilityNoteRequest
	_ = c.ShouldBindJSON(&req)
	capability, err := h.db.QuarantineEnvironmentCapability(env.ID, c.Param("tool"), req.Reason, session.UserID)
	if err != nil {
		writeCapabilityError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"capability": capability})
}

// RestoreEnvironmentCapability POST /api/environments/:id/capabilities/:tool/restore
func (h *ProjectHandler) RestoreEnvironmentCapability(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	capability, err := h.db.RestoreEnvironmentCapability(env.ID, c.Param("tool"), session.UserID)
	if err != nil {
		writeCapabilityError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"capability": capability})
}

// RevokeEnvironmentCapability POST /api/environments/:id/capabilities/:tool/revoke
func (h *ProjectHandler) RevokeEnvironmentCapability(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	var req environmentCapabilityNoteRequest
	_ = c.ShouldBindJSON(&req)
	capability, err := h.db.RevokeEnvironmentCapability(env.ID, c.Param("tool"), req.Reason, session.UserID)
	if err != nil {
		writeCapabilityError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"capability": capability})
}

type environmentCapabilityReplaceRequest struct {
	Source                string   `json:"source"`
	Implementation        string   `json:"implementation"`
	ImplementationVersion string   `json:"implementation_version"`
	ManifestHash          string   `json:"manifest_hash"`
	Dependencies          []string `json:"dependencies"`
	Reason                string   `json:"reason"`
}

// ReplaceEnvironmentCapability POST /api/environments/:id/capabilities/:tool/replace
func (h *ProjectHandler) ReplaceEnvironmentCapability(c *gin.Context) {
	env, session, ok := h.capabilityManageContext(c)
	if !ok {
		return
	}
	var req environmentCapabilityReplaceRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	capability, err := h.db.ReplaceEnvironmentCapability(env.ID, c.Param("tool"), req.Source, req.Implementation,
		req.ImplementationVersion, req.ManifestHash, req.Dependencies, req.Reason, session.UserID)
	if err != nil {
		writeCapabilityError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"capability": capability})
}

// EnvironmentCapabilityHistory GET /api/environments/:id/capabilities/:tool/history
func (h *ProjectHandler) EnvironmentCapabilityHistory(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	history, err := h.db.CapabilityHistory(env.ID, c.Param("tool"), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"history": history})
}

func (h *ProjectHandler) capabilityManageContext(c *gin.Context) (*database.Environment, security.Session, bool) {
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
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return nil, session, false
	}
	return env, session, true
}

func writeCapabilityError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, database.ErrCapabilityNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, database.ErrCapabilityTransition):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	}
}

// ListEnvironmentAudit GET /api/environments/:id/audit
func (h *ProjectHandler) ListEnvironmentAudit(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	events, err := h.db.ListEnvironmentAudit(env.ID, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"events": events})
}

// ListEnvironmentEvidence GET /api/environments/:id/evidence
func (h *ProjectHandler) ListEnvironmentEvidence(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	evidence, err := h.db.ListEnvironmentEvidence(env.ID, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"evidence": evidence})
}

// ListEnvironmentAttackChain GET /api/environments/:id/attack-chain
// Returns the chain accumulated in the environment, including nodes whose
// originating conversation has ended.
func (h *ProjectHandler) ListEnvironmentAttackChain(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	nodes, err := h.db.LoadEnvironmentAttackChainNodes(env.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	edges, err := h.db.LoadEnvironmentAttackChainEdges(env.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"nodes": nodes, "edges": edges})
}

// ListEnvironmentFacts GET /api/environments/:id/facts
// Facts that survive as environment-owned knowledge after their project ends.
func (h *ProjectHandler) ListEnvironmentFacts(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	facts, err := h.db.ListEnvironmentFacts(env.ID, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	edges, err := h.db.ListEnvironmentFactEdges(env.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"facts": facts, "edges": edges})
}

// ListEnvironmentApprovals GET /api/environments/:id/approvals
func (h *ProjectHandler) ListEnvironmentApprovals(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "100"))
	approvals, err := h.db.ListEnvironmentApprovals(env.ID, c.Query("status"), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"approvals": approvals})
}

type environmentApprovalDecision struct {
	Reason string `json:"reason"`
}

// DecideEnvironmentApproval POST /api/environments/:id/approvals/:approvalId/approve|deny
func (h *ProjectHandler) DecideEnvironmentApproval(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	approve := c.Param("action") == "approve"
	var req environmentApprovalDecision
	_ = c.ShouldBindJSON(&req)
	approval, err := h.db.GetEnvironmentApproval(c.Param("approvalId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if approval.EnvironmentID != env.ID {
		c.JSON(http.StatusNotFound, gin.H{"error": "approval belongs to another environment"})
		return
	}
	decided, err := h.db.DecideEnvironmentApproval(approval.ID, approve, session.UserID, req.Reason, time.Now().UTC(), 30*time.Minute)
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	event := "approval.denied"
	if approve {
		event = "approval.approved"
	}
	_ = h.db.AppendEnvironmentAudit(env.ID, session.UserID, event, decided.ID, "{}")
	c.JSON(http.StatusOK, gin.H{"approval": decided})
}

// VerifyEnvironmentAudit GET /api/environments/:id/audit/verify
func (h *ProjectHandler) VerifyEnvironmentAudit(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	ok, brokenAt, err := h.db.VerifyEnvironmentAudit(env.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": ok, "broken_at": brokenAt})
}
