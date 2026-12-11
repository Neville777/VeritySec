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

func knowledgeRouter(f *envAuthFixture) *gin.Engine {
	ph := NewProjectHandler(f.db, zap.NewNop())
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.operator.ID, Scope: database.RBACScopeAssigned,
			Permissions: map[string]bool{"project:read": true, "project:write": true}})
		c.Next()
	})
	r.GET("/api/environments/:id/observations", ph.ListEnvironmentObservations)
	r.POST("/api/environments/:id/observations/:observationId/review", ph.ReviewEnvironmentObservation)
	r.GET("/api/environments/:id/observations/:observationId/reviews", ph.ListObservationReviews)
	r.GET("/api/environments/:id/observation-policy", ph.GetObservationPolicy)
	r.PUT("/api/environments/:id/observation-policy", ph.PutObservationPolicy)
	r.GET("/api/environments/:id/knowledge-links", ph.ListKnowledgeLinks)
	r.POST("/api/environments/:id/knowledge-links", ph.CreateKnowledgeLink)
	return r
}

func TestObservationPolicyEndpointsRequireManageAndGateSensitive(t *testing.T) {
	f, env, art, _ := newArtifactEndpointFixture(t)
	router := knowledgeRouter(f)
	base := "/api/environments/" + env.ID
	if _, err := f.db.InsertArtifactObservations(env.ID, art.ID, "", "format.sql", "2", []database.NewEnvironmentObservation{{
		Type: database.ObservationSecurity, Subject: "table.users", Predicate: "contains_credential_column", Object: "password_hash",
		Confidence: 0.9, EpistemicState: database.EpistemicObserved, Sensitivity: database.EnvironmentArtifactSensitivitySecret,
	}}); err != nil {
		t.Fatal(err)
	}

	w := serveJSON(t, router, http.MethodGet, base+"/observation-policy", nil)
	wantStatus(t, w, http.StatusForbidden, "non-member policy")
	if _, err := f.db.SetEnvironmentMemberRole(env.ID, f.operator.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	w = serveJSON(t, router, http.MethodPut, base+"/observation-policy", map[string]string{
		"sensitive_mode": "managers", "inferred_mode": "managers",
	})
	wantStatus(t, w, http.StatusForbidden, "viewer policy update")
	w = serveJSON(t, router, http.MethodGet, base+"/observations", nil)
	wantStatus(t, w, http.StatusOK, "viewer observations")
	if strings.Contains(w.Body.String(), "password_hash") {
		t.Fatalf("viewer should not see secret observation by default: %s", w.Body.String())
	}

	if _, err := f.db.SetEnvironmentMemberRole(env.ID, f.operator.ID, "editor"); err != nil {
		t.Fatal(err)
	}
	w = serveJSON(t, router, http.MethodPut, base+"/observation-policy", map[string]string{
		"sensitive_mode": "managers", "inferred_mode": "managers",
	})
	wantStatus(t, w, http.StatusOK, "editor policy update")
	w = serveJSON(t, router, http.MethodGet, base+"/observations?include_sensitive=true", nil)
	wantStatus(t, w, http.StatusOK, "editor sensitive observations")
	if !strings.Contains(w.Body.String(), "password_hash") {
		t.Fatalf("manager should see secret observation: %s", w.Body.String())
	}
}

func TestObservationReviewAndKnowledgeLinkEndpoints(t *testing.T) {
	f, env, art, _ := newArtifactEndpointFixture(t)
	router := knowledgeRouter(f)
	base := "/api/environments/" + env.ID
	if _, err := f.db.InsertArtifactObservations(env.ID, art.ID, "", "format.sql", "2", []database.NewEnvironmentObservation{{
		Type: database.ObservationStructure, Subject: "database", Predicate: "contains_table", Object: "users",
		Confidence: 0.9, EpistemicState: database.EpistemicObserved,
	}}); err != nil {
		t.Fatal(err)
	}
	obs, _ := f.db.ListEnvironmentObservations(env.ID, database.ObservationFilter{ArtifactID: art.ID})
	if len(obs) != 1 {
		t.Fatalf("observations = %d", len(obs))
	}
	reviewURL := base + "/observations/" + obs[0].ID + "/review"
	body := map[string]string{"state": "VALIDATED", "evidence_ref": "artifact:" + art.ID, "note": "confirmed"}

	if _, err := f.db.SetEnvironmentMemberRole(env.ID, f.operator.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	w := serveJSON(t, router, http.MethodPost, reviewURL, body)
	wantStatus(t, w, http.StatusForbidden, "viewer review")
	if _, err := f.db.SetEnvironmentMemberRole(env.ID, f.operator.ID, "editor"); err != nil {
		t.Fatal(err)
	}
	w = serveJSON(t, router, http.MethodPost, reviewURL, body)
	wantStatus(t, w, http.StatusOK, "editor review")
	if !strings.Contains(w.Body.String(), `"VALIDATED"`) {
		t.Fatalf("review body = %s", w.Body.String())
	}
	w = serveJSON(t, router, http.MethodGet, base+"/observations/"+obs[0].ID+"/reviews", nil)
	wantStatus(t, w, http.StatusOK, "review history")
	if !strings.Contains(w.Body.String(), "confirmed") {
		t.Fatalf("review history = %s", w.Body.String())
	}

	linkURL := base + "/knowledge-links"
	w = serveJSON(t, router, http.MethodPost, linkURL, map[string]string{
		"from_kind": "observation", "from_id": obs[0].ID, "to_kind": "artifact", "to_id": art.ID,
		"relation": "supported_by", "state": "HYPOTHESIS",
	})
	wantStatus(t, w, http.StatusCreated, "create link")
	w = serveJSON(t, router, http.MethodGet, linkURL, nil)
	wantStatus(t, w, http.StatusOK, "list links")
	if !strings.Contains(w.Body.String(), "supported_by") {
		t.Fatalf("links body = %s", w.Body.String())
	}
}
