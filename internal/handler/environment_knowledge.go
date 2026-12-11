package handler

import (
	"net/http"
	"strconv"

	"veritysec/internal/database"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
)

func observationSession(c *gin.Context) (security.Session, bool) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return security.Session{}, false
	}
	return session, true
}

// GetObservationPolicy GET /api/environments/:id/observation-policy
func (h *ProjectHandler) GetObservationPolicy(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	session, _ := observationSession(c)
	access, err := h.db.ObservationAccess(env.ID, session.UserID, session.Scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": access.Policy,
		"effective": gin.H{"sensitive": access.CanSensitive, "inferred": access.CanInferred}})
}

// PutObservationPolicy PUT /api/environments/:id/observation-policy
func (h *ProjectHandler) PutObservationPolicy(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	var body struct {
		SensitiveMode string `json:"sensitive_mode"`
		InferredMode  string `json:"inferred_mode"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	session, _ := observationSession(c)
	policy, err := h.db.SetObservationPolicy(env.ID, body.SensitiveMode, body.InferredMode, session.UserID)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": policy})
}

// ReviewEnvironmentObservation POST /api/environments/:id/observations/:observationId/review
func (h *ProjectHandler) ReviewEnvironmentObservation(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	var body struct {
		State       string `json:"state"`
		EvidenceRef string `json:"evidence_ref"`
		Note        string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	session, _ := observationSession(c)
	obs, err := h.db.ReviewEnvironmentObservation(env.ID, c.Param("observationId"), body.State, body.EvidenceRef, body.Note, session.UserID)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"observation": obs})
}

// ListObservationReviews GET /api/environments/:id/observations/:observationId/reviews
func (h *ProjectHandler) ListObservationReviews(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	if _, err := h.db.GetEnvironmentObservation(env.ID, c.Param("observationId")); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	limit, _ := strconv.Atoi(c.Query("limit"))
	rows, err := h.db.ListObservationReviews(env.ID, c.Param("observationId"), limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"reviews": rows})
}

// ListKnowledgeLinks GET /api/environments/:id/knowledge-links
func (h *ProjectHandler) ListKnowledgeLinks(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	limit, _ := strconv.Atoi(c.Query("limit"))
	rows, err := h.db.ListKnowledgeLinks(env.ID, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"links": rows})
}

// CreateKnowledgeLink POST /api/environments/:id/knowledge-links
func (h *ProjectHandler) CreateKnowledgeLink(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	var body struct {
		FromKind   string  `json:"from_kind"`
		FromID     string  `json:"from_id"`
		ToKind     string  `json:"to_kind"`
		ToID       string  `json:"to_id"`
		Relation   string  `json:"relation"`
		State      string  `json:"state"`
		Confidence float64 `json:"confidence"`
		Note       string  `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	session, _ := observationSession(c)
	link, err := h.db.CreateKnowledgeLink(env.ID, database.CreateKnowledgeLinkInput{
		FromKind: body.FromKind, FromID: body.FromID, ToKind: body.ToKind, ToID: body.ToID,
		Relation: body.Relation, Epistemic: body.State, Confidence: body.Confidence, Note: body.Note,
	}, session.UserID)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"link": link})
}
