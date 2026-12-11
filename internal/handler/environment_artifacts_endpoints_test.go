package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"veritysec/internal/artifactstream"
	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func newArtifactEndpointFixture(t *testing.T) (*envAuthFixture, *database.Environment, *database.EnvironmentArtifact, *artifactstream.Store) {
	t.Helper()
	f := newEnvAuthFixture(t)
	env, err := f.db.CreateEnvironment(f.admin.ID, "Artifact endpoints", "")
	if err != nil {
		t.Fatal(err)
	}
	store := artifactstream.New(f.db, artifactstream.Config{Root: t.TempDir()}, zap.NewNop())
	ctx := mcp.WithMCPEnvironmentID(context.Background(), env.ID)
	w := store.NewSink(ctx, "sqlmap").(*artifactstream.Writer)
	_, _ = w.Write([]byte("CREATE TABLE users (id int);\n"))
	w.Finalize(true, "")
	rows, err := f.db.ListEnvironmentArtifacts(env.ID, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("artifact rows=%d err=%v", len(rows), err)
	}
	return f, env, rows[0], store
}

func artifactEndpointRouter(f *envAuthFixture, store *artifactstream.Store) *gin.Engine {
	ph := NewProjectHandler(f.db, zap.NewNop())
	ph.SetArtifactStore(store)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.operator.ID, Scope: database.RBACScopeAssigned, Permissions: map[string]bool{"project:read": true}})
		c.Next()
	})
	router.GET("/api/environments/:id/artifacts/:artifactId/chunks", ph.ListEnvironmentArtifactChunks)
	router.GET("/api/environments/:id/artifacts/:artifactId/processing", ph.ListEnvironmentArtifactProcessing)
	router.POST("/api/environments/:id/artifacts/:artifactId/verify", ph.VerifyEnvironmentArtifact)
	return router
}

func TestArtifactChunksProcessingAndVerifyRequireMembership(t *testing.T) {
	f, env, art, store := newArtifactEndpointFixture(t)
	router := artifactEndpointRouter(f, store)
	base := "/api/environments/" + env.ID + "/artifacts/" + art.ID
	for _, req := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, base + "/chunks"},
		{http.MethodGet, base + "/processing"},
		{http.MethodPost, base + "/verify"},
	} {
		w := serveJSON(t, router, req.method, req.path, nil)
		wantStatus(t, w, http.StatusForbidden, "non-member "+req.path)
	}

	if _, err := f.db.SetEnvironmentMemberRole(env.ID, f.operator.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	w := serveJSON(t, router, http.MethodGet, base+"/chunks", nil)
	wantStatus(t, w, http.StatusOK, "member chunks")
	if !strings.Contains(w.Body.String(), `"durable_bytes"`) || !strings.Contains(w.Body.String(), `"chunks"`) {
		t.Fatalf("chunks body = %s", w.Body.String())
	}
	w = serveJSON(t, router, http.MethodGet, base+"/processing", nil)
	wantStatus(t, w, http.StatusOK, "member processing")
	if !strings.Contains(w.Body.String(), `"processing"`) {
		t.Fatalf("processing body = %s", w.Body.String())
	}
	w = serveJSON(t, router, http.MethodPost, base+"/verify", nil)
	wantStatus(t, w, http.StatusOK, "member verify")
	var body struct {
		Verified bool `json:"verified"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || !body.Verified {
		t.Fatalf("verify body = %s", w.Body.String())
	}

	other, err := f.db.CreateEnvironment(f.admin.ID, "Other artifact env", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.SetEnvironmentMemberRole(other.ID, f.operator.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	w = serveJSON(t, router, http.MethodGet, "/api/environments/"+other.ID+"/artifacts/"+art.ID+"/chunks", nil)
	wantStatus(t, w, http.StatusNotFound, "cross-environment artifact")
}

func TestVerifyReportsTamperedContent(t *testing.T) {
	f, env, art, store := newArtifactEndpointFixture(t)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.admin.ID, Scope: database.RBACScopeAll, Permissions: map[string]bool{"project:read": true}})
		c.Next()
	})
	ph := NewProjectHandler(f.db, zap.NewNop())
	ph.SetArtifactStore(store)
	router.POST("/api/environments/:id/artifacts/:artifactId/verify", ph.VerifyEnvironmentArtifact)
	url := "/api/environments/" + env.ID + "/artifacts/" + art.ID + "/verify"

	w := serveJSON(t, router, http.MethodPost, url, nil)
	wantStatus(t, w, http.StatusOK, "verify clean")
	if !strings.Contains(w.Body.String(), `"verified":true`) {
		t.Fatalf("clean verify = %s", w.Body.String())
	}

	abs := store.Root() + "/" + art.StoragePath
	fh, err := os.OpenFile(abs, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fh.WriteString("tampered")
	_ = fh.Close()
	w = serveJSON(t, router, http.MethodPost, url, nil)
	wantStatus(t, w, http.StatusOK, "verify tampered")
	if !strings.Contains(w.Body.String(), `"verified":false`) {
		t.Fatalf("tampered verify = %s", w.Body.String())
	}
}
