package handler

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"veritysec/internal/artifactstream"
	"veritysec/internal/database"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestEnvironmentArtifactsRequireMembership(t *testing.T) {
	f := newEnvAuthFixture(t)
	env, err := f.db.CreateEnvironment(f.admin.ID, "Artifacts", "")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store := artifactstream.New(f.db, artifactstream.Config{Root: root}, zap.NewNop())
	ph := NewProjectHandler(f.db, zap.NewNop())
	ph.SetArtifactStore(store)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.operator.ID, Scope: database.RBACScopeAssigned, Permissions: map[string]bool{"project:read": true}})
		c.Next()
	})
	router.GET("/api/environments/:id/artifacts", ph.ListEnvironmentArtifacts)

	w := serveJSON(t, router, http.MethodGet, "/api/environments/"+env.ID+"/artifacts", nil)
	wantStatus(t, w, http.StatusForbidden, "non-member")

	if _, err := f.db.SetEnvironmentMemberRole(env.ID, f.operator.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	w = serveJSON(t, router, http.MethodGet, "/api/environments/"+env.ID+"/artifacts", nil)
	wantStatus(t, w, http.StatusOK, "member")
}

func TestLinkEnvironmentProject(t *testing.T) {
	f := newEnvAuthFixture(t)
	env, err := f.db.CreateEnvironment(f.admin.ID, "Linkable", "")
	if err != nil {
		t.Fatal(err)
	}
	project, err := f.db.CreateProject(&database.Project{Name: "Linked project"})
	if err != nil {
		t.Fatal(err)
	}
	ph := NewProjectHandler(f.db, zap.NewNop())
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.admin.ID, Scope: database.RBACScopeAll, Permissions: map[string]bool{"project:write": true}})
		c.Next()
	})
	router.POST("/api/environments/:id/projects", ph.LinkEnvironmentProject)

	w := serveJSON(t, router, http.MethodPost, "/api/environments/"+env.ID+"/projects", map[string]string{"project_id": project.ID})
	wantStatus(t, w, http.StatusOK, "link project")
	updated, err := f.db.GetEnvironment(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ProjectID != project.ID {
		t.Fatalf("environment project = %q, want %q", updated.ProjectID, project.ID)
	}
}

func TestEnvironmentArtifactProjectFilterMustBeLinked(t *testing.T) {
	f := newEnvAuthFixture(t)
	env, err := f.db.CreateEnvironment(f.admin.ID, "Linked", "")
	if err != nil {
		t.Fatal(err)
	}
	ph := NewProjectHandler(f.db, zap.NewNop())
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.admin.ID, Scope: database.RBACScopeAll, Permissions: map[string]bool{"project:read": true}})
		c.Next()
	})
	router.GET("/api/environments/:id/artifacts", ph.ListEnvironmentArtifacts)

	w := serveJSON(t, router, http.MethodGet, "/api/environments/"+env.ID+"/artifacts?project_id=unlinked", nil)
	wantStatus(t, w, http.StatusNotFound, "unlinked project")

	proj, err := f.db.CreateProject(&database.Project{Name: "Artifact project"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`INSERT INTO environment_projects (environment_id, project_id, linked_at) VALUES (?, ?, ?)`, env.ID, proj.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := f.db.BeginEnvironmentArtifact(&database.EnvironmentArtifact{ID: "a1", EnvironmentID: env.ID, ProjectID: proj.ID, ExecutionID: "e1", ToolName: "nmap", State: database.EnvironmentArtifactComplete}); err != nil {
		t.Fatal(err)
	}
	w = serveJSON(t, router, http.MethodGet, "/api/environments/"+env.ID+"/artifacts?project_id="+proj.ID, nil)
	wantStatus(t, w, http.StatusOK, "linked project")
}

func TestArtifactDownloadIsAttachmentAndEnvScoped(t *testing.T) {
	f := newEnvAuthFixture(t)
	env, err := f.db.CreateEnvironment(f.admin.ID, "Download", "")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	objectRel := filepath.ToSlash(filepath.Join("objects", "ab", "abc123"))
	objectAbs := filepath.Join(root, filepath.FromSlash(objectRel))
	if err := os.MkdirAll(filepath.Dir(objectAbs), 0o700); err != nil {
		t.Fatal(err)
	}
	tamperChmod(objectAbs)
	if err := os.WriteFile(objectAbs, []byte("<html>target</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := artifactstream.New(f.db, artifactstream.Config{Root: root}, zap.NewNop())
	if err := f.db.BeginEnvironmentArtifact(&database.EnvironmentArtifact{
		ID: "art-1", EnvironmentID: env.ID, ExecutionID: "exec-1", ToolName: "curl",
		Kind: "html", ContentType: "text/html; charset=utf-8", State: database.EnvironmentArtifactComplete,
		StoragePath: objectRel, SizeBytes: 18,
	}); err != nil {
		t.Fatal(err)
	}
	ph := NewProjectHandler(f.db, zap.NewNop())
	ph.SetArtifactStore(store)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.admin.ID, Scope: database.RBACScopeAll, Permissions: map[string]bool{"project:read": true}})
		c.Next()
	})
	router.GET("/api/environments/:id/artifacts/:artifactId/content", ph.DownloadEnvironmentArtifact)

	w := serveJSON(t, router, http.MethodGet, "/api/environments/"+env.ID+"/artifacts/art-1/content", nil)
	wantStatus(t, w, http.StatusOK, "download")
	if got := w.Body.String(); got != "<html>target</html>" {
		t.Fatalf("body = %q", got)
	}
	if ct := w.Header().Get("Content-Disposition"); ct == "" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing download headers: %v", w.Header())
	}

	other, _ := f.db.CreateEnvironment(f.admin.ID, "Other", "")
	w = serveJSON(t, router, http.MethodGet, "/api/environments/"+other.ID+"/artifacts/art-1/content", nil)
	wantStatus(t, w, http.StatusNotFound, "cross-environment")
}
