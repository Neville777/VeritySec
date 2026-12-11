package handler

import (
	"net/http"
	"strings"
	"testing"

	"veritysec/internal/database"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func seedObservation(t *testing.T, f *envAuthFixture, envID, artifactID string) {
	t.Helper()
	_, err := f.db.InsertArtifactObservations(envID, artifactID, "", "format.sql", "2", []database.NewEnvironmentObservation{{
		Type: database.ObservationSecurity, Subject: "table.users", Predicate: "contains_credential_column", Object: "password_hash",
		Confidence: 0.95, EpistemicState: database.EpistemicObserved,
	}})
	if err != nil {
		t.Fatal(err)
	}
}

func observationRouter(f *envAuthFixture) *gin.Engine {
	ph := NewProjectHandler(f.db, zap.NewNop())
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.operator.ID, Scope: database.RBACScopeAssigned, Permissions: map[string]bool{"project:read": true, "project:write": true}})
		c.Next()
	})
	router.GET("/api/environments/:id/observations", ph.ListEnvironmentObservations)
	router.GET("/api/environments/:id/artifacts/:artifactId/observations", ph.ListArtifactObservations)
	router.POST("/api/environments/:id/artifacts/:artifactId/reprocess", ph.ReprocessEnvironmentArtifact)
	return router
}

func TestObservationEndpointsRequireMembershipAndStayEnvironmentScoped(t *testing.T) {
	f, env, art, _ := newArtifactEndpointFixture(t)
	seedObservation(t, f, env.ID, art.ID)
	router := observationRouter(f)
	base := "/api/environments/" + env.ID

	for _, path := range []string{base + "/observations", base + "/artifacts/" + art.ID + "/observations"} {
		w := serveJSON(t, router, http.MethodGet, path, nil)
		wantStatus(t, w, http.StatusForbidden, "non-member "+path)
	}

	if _, err := f.db.SetEnvironmentMemberRole(env.ID, f.operator.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	w := serveJSON(t, router, http.MethodGet, base+"/observations?include_sensitive=true", nil)
	wantStatus(t, w, http.StatusOK, "member environment observations")
	if !strings.Contains(w.Body.String(), "password_hash") || !strings.Contains(w.Body.String(), `"SECURITY_OBSERVATION"`) {
		t.Fatalf("body = %s", w.Body.String())
	}
	w = serveJSON(t, router, http.MethodGet, base+"/artifacts/"+art.ID+"/observations", nil)
	wantStatus(t, w, http.StatusOK, "member artifact observations")

	other, err := f.db.CreateEnvironment(f.admin.ID, "Other observation env", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.SetEnvironmentMemberRole(other.ID, f.operator.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	w = serveJSON(t, router, http.MethodGet, "/api/environments/"+other.ID+"/artifacts/"+art.ID+"/observations", nil)
	wantStatus(t, w, http.StatusNotFound, "artifact from another environment")
}

func TestReprocessRequiresManageRights(t *testing.T) {
	f, env, art, _ := newArtifactEndpointFixture(t)
	router := observationRouter(f)
	url := "/api/environments/" + env.ID + "/artifacts/" + art.ID + "/reprocess"

	if _, err := f.db.SetEnvironmentMemberRole(env.ID, f.operator.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	w := serveJSON(t, router, http.MethodPost, url, map[string]string{})
	wantStatus(t, w, http.StatusForbidden, "viewer reprocess")

	if _, err := f.db.SetEnvironmentMemberRole(env.ID, f.operator.ID, "editor"); err != nil {
		t.Fatal(err)
	}
	w = serveJSON(t, router, http.MethodPost, url, map[string]string{"parser_version": "9"})
	wantStatus(t, w, http.StatusAccepted, "editor reprocess")
	if !strings.Contains(w.Body.String(), `"parser_version":"9"`) {
		t.Fatalf("body = %s", w.Body.String())
	}
	runs, err := f.db.ListEnvironmentArtifactProcessing(art.ID)
	if err != nil || len(runs) == 0 {
		t.Fatalf("runs=%d err=%v", len(runs), err)
	}
}
