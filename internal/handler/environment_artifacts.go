package handler

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"veritysec/internal/artifactstream"
	"veritysec/internal/database"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
)

// SetArtifactStore wires the environment artifact store used by the streaming
// executor. Handlers return 503 when it is not configured.
func (h *ProjectHandler) SetArtifactStore(store *artifactstream.Store) {
	h.artifacts = store
}

// ListEnvironmentArtifacts GET /api/environments/:id/artifacts?project_id=&limit=
// Streamed tool output owned by the environment. The project filter is verified
// against environment_projects so it cannot be used to probe another project.
func (h *ProjectHandler) ListEnvironmentArtifacts(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	projectID := strings.TrimSpace(c.Query("project_id"))
	if projectID != "" && !h.environmentHasProject(env.ID, projectID) {
		c.JSON(http.StatusNotFound, gin.H{"error": "project is not linked to this environment"})
		return
	}
	limit := parseArtifactLimit(c.Query("limit"))
	rows, err := h.db.ListEnvironmentArtifacts(env.ID, projectID, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"artifacts": rows})
}

// GetEnvironmentArtifact GET /api/environments/:id/artifacts/:artifactId
func (h *ProjectHandler) GetEnvironmentArtifact(c *gin.Context) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	a, err := h.db.GetEnvironmentArtifact(env.ID, c.Param("artifactId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"artifact": a})
}

// DownloadEnvironmentArtifact GET /api/environments/:id/artifacts/:artifactId/content
// Serves the bytes received so far. Always an attachment: tool output can be
// HTML from a target and must not execute in the VeritySec origin.
func (h *ProjectHandler) DownloadEnvironmentArtifact(c *gin.Context) {
	if h.artifacts == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "artifact store is not configured"})
		return
	}
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return
	}
	a, err := h.db.GetEnvironmentArtifact(env.ID, c.Param("artifactId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	content, err := h.artifacts.Open(a)
	if errors.Is(err, os.ErrNotExist) {
		c.JSON(http.StatusGone, gin.H{"error": "artifact content is no longer stored", "artifact": a})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer content.Close()
	if err := authenticateContentBeforeServe(content); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "artifact content failed authentication: " + err.Error()})
		return
	}
	name := artifactFilename(a)
	contentType := a.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	c.Header("Content-Type", contentType)
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Content-Security-Policy", "sandbox")
	c.Header("Content-Disposition", `attachment; filename="`+name+`"`)
	c.Header("X-Artifact-State", a.State)
	c.Header("X-Artifact-SHA256", a.SHA256)
	c.Header("X-Artifact-Durable-Bytes", strconv.FormatInt(a.DurableBytes, 10))
	http.ServeContent(c.Writer, c.Request, name, content.ModTime(), content)
}

// ListEnvironmentArtifactChunks GET /api/environments/:id/artifacts/:artifactId/chunks
// Metadata for every sealed, fsynced segment, ordered by sequence.
func (h *ProjectHandler) ListEnvironmentArtifactChunks(c *gin.Context) {
	a, ok := h.artifactForRequest(c)
	if !ok {
		return
	}
	chunks, err := h.db.ListEnvironmentArtifactChunks(a.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	related, _ := h.db.ListRelatedEnvironmentArtifacts(a.ID)
	c.JSON(http.StatusOK, gin.H{
		"artifact_id":    a.ID,
		"state":          a.State,
		"received_bytes": a.ReceivedBytes,
		"durable_bytes":  a.DurableBytes,
		"chunks":         chunks,
		"relationships":  related,
	})
}

// DownloadEnvironmentArtifactChunk GET /api/environments/:id/artifacts/:artifactId/chunks/:sequence
// Serves one retained segment. Segments are folded into the object on finalize
// unless the store is configured to retain them.
func (h *ProjectHandler) DownloadEnvironmentArtifactChunk(c *gin.Context) {
	a, ok := h.artifactForRequest(c)
	if !ok {
		return
	}
	seq, err := strconv.Atoi(c.Param("sequence"))
	if err != nil || seq < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "sequence must be a non-negative integer"})
		return
	}
	chunks, err := h.db.ListEnvironmentArtifactChunks(a.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	for _, ch := range chunks {
		if ch.Sequence != seq {
			continue
		}
		if h.artifacts == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "artifact store is not configured"})
			return
		}
		content, oerr := h.artifacts.OpenChunk(a, ch)
		if errors.Is(oerr, os.ErrNotExist) {
			c.JSON(http.StatusGone, gin.H{"error": "segment was consolidated into the final object", "chunk": ch})
			return
		}
		if oerr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": oerr.Error()})
			return
		}
		defer content.Close()
		if err := authenticateContentBeforeServe(content); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "artifact chunk failed authentication: " + err.Error()})
			return
		}
		c.Header("Content-Type", "application/octet-stream")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("Content-Disposition", `attachment; filename="chunk-`+strconv.Itoa(seq)+`.part"`)
		c.Header("X-Chunk-SHA256", ch.SHA256)
		http.ServeContent(c.Writer, c.Request, "chunk-"+strconv.Itoa(seq)+".part", content.ModTime(), content)
		return
	}
	c.JSON(http.StatusNotFound, gin.H{"error": "chunk not found"})
}

// ListEnvironmentArtifactProcessing GET /api/environments/:id/artifacts/:artifactId/processing
func (h *ProjectHandler) ListEnvironmentArtifactProcessing(c *gin.Context) {
	a, ok := h.artifactForRequest(c)
	if !ok {
		return
	}
	runs, err := h.db.ListEnvironmentArtifactProcessing(a.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"artifact_id": a.ID, "processing": runs})
}

// VerifyEnvironmentArtifact POST /api/environments/:id/artifacts/:artifactId/verify
// Recomputes the content hash and compares it with the recorded value.
func (h *ProjectHandler) VerifyEnvironmentArtifact(c *gin.Context) {
	if h.artifacts == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "artifact store is not configured"})
		return
	}
	a, ok := h.artifactForRequest(c)
	if !ok {
		return
	}
	content, sha, size, err := h.artifacts.Verify(a)
	if content != nil {
		_ = content.Close()
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error(), "artifact_id": a.ID})
		return
	}
	verified := a.State != database.EnvironmentArtifactStreaming && a.SHA256 != "" && sha == a.SHA256 && size == a.SizeBytes
	c.JSON(http.StatusOK, gin.H{
		"artifact_id":    a.ID,
		"verified":       verified,
		"state":          a.State,
		"recorded_sha":   a.SHA256,
		"observed_sha":   sha,
		"recorded_size":  a.SizeBytes,
		"observed_size":  size,
		"durable_bytes":  a.DurableBytes,
		"received_bytes": a.ReceivedBytes,
	})
}

// authenticateContentBeforeServe forces the content's authentication (decryption
// MAC or plaintext hash path) before the handler writes status or bytes. A
// tampered artifact must fail as an error response, never as a short body.
func authenticateContentBeforeServe(content *artifactstream.Content) error {
	if content == nil || content.Size() == 0 {
		return nil
	}
	// Full authentication: every file's MAC and, for finalized artifacts, the
	// recorded plaintext digest and size. The result is cached on the Content.
	if err := content.Authenticate(); err != nil {
		return err
	}
	_, err := content.Seek(0, io.SeekStart)
	return err
}

// artifactForRequest resolves the environment, checks membership and loads the
// artifact scoped to that environment. It writes the response on failure.
func (h *ProjectHandler) artifactForRequest(c *gin.Context) (*database.EnvironmentArtifact, bool) {
	env, err := h.db.GetEnvironment(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return nil, false
	}
	if allowed, reason := h.environmentAccessCheck(c, env); !allowed {
		c.JSON(http.StatusForbidden, gin.H{"error": reason})
		return nil, false
	}
	a, err := h.db.GetEnvironmentArtifact(env.ID, c.Param("artifactId"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return nil, false
	}
	return a, true
}

// ListProjectArtifacts GET /api/projects/:id/artifacts
// Everything streamed for the project, across the environments linked to it.
func (h *ProjectHandler) ListProjectArtifacts(c *gin.Context) {
	id := c.Param("id")
	session, _ := security.CurrentSession(c)
	scope := session.ScopeFor("project:read")
	if _, err := h.db.GetProject(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Project not found"})
		return
	}
	if !h.db.UserCanAccessResource(session.UserID, scope, "project", id) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Project not found"})
		return
	}
	rows, err := h.db.ListProjectArtifacts(id, parseArtifactLimit(c.Query("limit")))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"artifacts": rows})
}

func (h *ProjectHandler) environmentHasProject(environmentID, projectID string) bool {
	var count int
	if err := h.db.QueryRow(`SELECT COUNT(*) FROM environment_projects WHERE environment_id=? AND project_id=?`,
		environmentID, projectID).Scan(&count); err != nil {
		return false
	}
	return count > 0
}

func parseArtifactLimit(raw string) int {
	limit, _ := strconv.Atoi(strings.TrimSpace(raw))
	if limit <= 0 || limit > 500 {
		return 100
	}
	return limit
}

func artifactFilename(a *database.EnvironmentArtifact) string {
	base := strings.TrimSpace(a.ToolName)
	if base == "" {
		base = "artifact"
	}
	base = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		default:
			return '-'
		}
	}, base)
	ext := ""
	if a.ContentType != "" {
		switch {
		case strings.Contains(a.ContentType, "sqlite"):
			ext = ".sqlite"
		case strings.Contains(a.ContentType, "sql"):
			ext = ".sql"
		case strings.Contains(a.ContentType, "json"):
			ext = ".json"
		case strings.Contains(a.ContentType, "csv"):
			ext = ".csv"
		case strings.Contains(a.ContentType, "html"):
			ext = ".html"
		case strings.Contains(a.ContentType, "xml"):
			ext = ".xml"
		case strings.Contains(a.ContentType, "png"):
			ext = ".png"
		case strings.Contains(a.ContentType, "jpeg"):
			ext = ".jpg"
		case strings.Contains(a.ContentType, "zip"):
			ext = ".zip"
		case strings.Contains(a.ContentType, "gzip"):
			ext = ".gz"
		case strings.Contains(a.ContentType, "pdf"):
			ext = ".pdf"
		}
	}
	if a.State == database.EnvironmentArtifactPartial {
		ext += ".partial"
	}
	suffix := strings.TrimSpace(a.ExecutionID)
	if suffix == "" {
		suffix = a.ID
	}
	suffix = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}, suffix)
	return filepath.Base(base) + "-" + suffix + ext
}
