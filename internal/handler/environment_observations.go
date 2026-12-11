package handler

import (
	"net/http"
	"strconv"
	"strings"

	"veritysec/internal/artifactstream"
	"veritysec/internal/database"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
)

// ListEnvironmentObservations GET /api/environments/:id/observations?type=&status=&artifact_id=&query=&limit=
// Artifact-derived knowledge (structure, security observations, relationships)
// owned by the environment, never raw artifact content.
func (h *ProjectHandler) ListEnvironmentObservations(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	session, _ := security.CurrentSession(c)
	access, err := h.db.ObservationAccess(env.ID, session.UserID, session.Scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	includeSensitive := requestBool(c, "include_sensitive") && access.CanSensitive
	includeInferred := !requestBool(c, "exclude_inferred") && access.CanInferred
	filter := database.ObservationFilter{
		ArtifactID:       strings.TrimSpace(c.Query("artifact_id")),
		Type:             strings.TrimSpace(c.Query("type")),
		Status:           strings.TrimSpace(c.Query("status")),
		EpistemicState:   strings.TrimSpace(c.Query("state")),
		Query:            strings.TrimSpace(c.Query("query")),
		IncludeClosed:    c.Query("include_closed") == "true",
		ExcludeSensitive: !includeSensitive,
		ExcludeInferred:  !includeInferred,
	}
	filter.Limit, _ = strconv.Atoi(c.Query("limit"))
	if filter.ArtifactID != "" {
		if _, err := h.db.GetEnvironmentArtifact(env.ID, filter.ArtifactID); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "artifact is not in this environment"})
			return
		}
	}
	if filter.Type != "" && !database.ValidObservationType(filter.Type) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown observation type"})
		return
	}
	rows, err := h.db.ListEnvironmentObservations(env.ID, filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	counts, _ := h.db.CountEnvironmentObservations(env.ID, false, includeSensitive)
	c.JSON(http.StatusOK, gin.H{"observations": rows, "counts": counts,
		"access": gin.H{"sensitive": includeSensitive, "inferred": includeInferred,
			"sensitive_mode": access.Policy.SensitiveMode, "inferred_mode": access.Policy.InferredMode}})
}

// ListArtifactObservations GET /api/environments/:id/artifacts/:artifactId/observations
func (h *ProjectHandler) ListArtifactObservations(c *gin.Context) {
	a, ok := h.artifactForRequest(c)
	if !ok {
		return
	}
	session, _ := security.CurrentSession(c)
	access, err := h.db.ObservationAccess(a.EnvironmentID, session.UserID, session.Scope)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	rows, err := h.db.ListEnvironmentObservations(a.EnvironmentID, database.ObservationFilter{
		ArtifactID: a.ID, IncludeClosed: true, Limit: 500,
		ExcludeSensitive: !access.CanSensitive, ExcludeInferred: !access.CanInferred,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"artifact_id": a.ID, "observations": rows})
}

// ReprocessEnvironmentArtifact POST /api/environments/:id/artifacts/:artifactId/reprocess
// Reopens the parser run for the artifact's format. Requires environment manage
// rights; the artifact bytes are never modified.
func (h *ProjectHandler) ReprocessEnvironmentArtifact(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentManageCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	a, err := h.db.GetEnvironmentArtifact(env.ID, c.Param("artifactId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	var body struct {
		ParserVersion string `json:"parser_version"`
	}
	_ = c.ShouldBindJSON(&body)
	processor := "format." + strings.TrimSpace(a.Format)
	switch a.Format {
	case "json", "jsonl", "csv", "tsv", "sql", "xml", "html", "text":
	default:
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "format " + a.Format + " has no text parser yet", "artifact": a})
		return
	}
	version := strings.TrimSpace(body.ParserVersion)
	if version == "" {
		version = artifactstream.ProcessorVersion
	}
	if a.State != database.EnvironmentArtifactComplete && a.State != database.EnvironmentArtifactPartial {
		c.JSON(http.StatusConflict, gin.H{"error": "artifact is still being captured", "artifact": a})
		return
	}
	if err := h.db.RequeueEnvironmentArtifactProcessing(a.ID, env.ID, processor, version); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	runs, _ := h.db.ListEnvironmentArtifactProcessing(a.ID)
	c.JSON(http.StatusAccepted, gin.H{"artifact_id": a.ID, "processor": processor, "parser_version": version, "processing": runs})
}

func requestBool(c *gin.Context, key string) bool {
	v := strings.ToLower(strings.TrimSpace(c.Query(key)))
	return v == "1" || v == "true"
}
