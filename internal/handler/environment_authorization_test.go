package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

type envAuthFixture struct {
	db           *database.DB
	admin        *database.RBACUser
	operator     *database.RBACUser
	adminHTTP    *gin.Engine
	opHTTP       *gin.Engine
	evidenceRoot string
}

func newEnvAuthFixture(t *testing.T) *envAuthFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "env-auth.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	admin, err := db.CreateRBACUser("env-admin", "Environment Admin", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	operator, err := db.CreateRBACUser("env-operator", "Environment Operator", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	adminSession := security.Session{
		UserID: admin.ID, Username: admin.Username, Scope: database.RBACScopeAll,
		Permissions: map[string]bool{"project:read": true, "project:write": true},
	}
	opSession := security.Session{
		UserID: operator.ID, Username: operator.Username, Scope: database.RBACScopeAssigned,
		Permissions: map[string]bool{"project:read": true, "project:write": true},
	}
	evidenceRoot := t.TempDir()
	return &envAuthFixture{
		db: db, admin: admin, operator: operator,
		adminHTTP:    envAuthRouter(db, adminSession, evidenceRoot),
		opHTTP:       envAuthRouter(db, opSession, evidenceRoot),
		evidenceRoot: evidenceRoot,
	}
}

func envAuthRouter(db *database.DB, session security.Session, evidenceRoot string) *gin.Engine {
	projectHandler := NewProjectHandler(db, zap.NewNop())
	investigationHandler := NewInvestigationHandler(db, &config.OpenAIConfig{}, zap.NewNop())
	engagementHandler := NewEngagementHandler(db, evidenceRoot, zap.NewNop())

	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, session)
		c.Next()
	})
	r.Use(security.RBACMiddleware(db))
	r.GET("/api/environments", projectHandler.ListEnvironments)
	r.GET("/api/environments/:id", projectHandler.GetEnvironment)
	r.POST("/api/environments/:id/conversations", projectHandler.AttachEnvironmentConversation)
	r.POST("/api/investigations", investigationHandler.Create)
	r.GET("/api/investigations/:id", investigationHandler.Get)
	r.POST("/api/investigations/:id/checks/:checkId", investigationHandler.SetCheck)
	r.GET("/api/evidence/:id", engagementHandler.GetEvidence)
	r.GET("/api/environments/:id/activity", projectHandler.ListEnvironmentActivity)
	r.POST("/api/environments/:id/investigations/:investigationId/resume", projectHandler.ResumeEnvironmentInvestigation)
	r.GET("/api/environments/:id/members", projectHandler.ListEnvironmentMembers)
	r.POST("/api/environments/:id/members", projectHandler.AddEnvironmentMember)
	r.PUT("/api/environments/:id/members/:userId", projectHandler.UpdateEnvironmentMember)
	r.DELETE("/api/environments/:id/members/:userId", projectHandler.RemoveEnvironmentMember)
	r.GET("/api/environments/:id/policy", projectHandler.GetEnvironmentPolicy)
	r.PUT("/api/environments/:id/policy", projectHandler.UpdateEnvironmentPolicy)
	r.GET("/api/environments/:id/capabilities", projectHandler.ListEnvironmentCapabilities)
	r.PUT("/api/environments/:id/capabilities/:tool", projectHandler.UpdateEnvironmentCapability)
	r.GET("/api/environments/:id/audit", projectHandler.ListEnvironmentAudit)
	r.GET("/api/environments/:id/audit/verify", projectHandler.VerifyEnvironmentAudit)
	r.GET("/api/environments/:id/approvals", projectHandler.ListEnvironmentApprovals)
	r.POST("/api/environments/:id/approvals/:approvalId/:action", projectHandler.DecideEnvironmentApproval)
	return r
}

func serveJSON(t *testing.T, router *gin.Engine, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func wantStatus(t *testing.T, w *httptest.ResponseRecorder, want int, label string) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("%s: status=%d want=%d body=%s", label, w.Code, want, w.Body.String())
	}
}

func createOwnedConversation(t *testing.T, db *database.DB, title, ownerID string) *database.Conversation {
	t.Helper()
	conv, err := db.CreateConversation(title, database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE conversations SET owner_user_id = ? WHERE id = ?`, ownerID, conv.ID); err != nil {
		t.Fatal(err)
	}
	return conv
}

func createAuthInvestigation(t *testing.T, db *database.DB, convID, projectID, engagementID string) *database.Investigation {
	t.Helper()
	inv, err := db.CreateInvestigation(&database.Investigation{
		ConversationID: convID, ProjectID: projectID, EngagementID: engagementID,
		CaseID: "AUTH-1", Title: "authorization boundary", BudgetTokens: 1000,
	}, []database.CheckSpec{{CheckID: "check-1", Question: "q", Required: true}})
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func addEnvironmentMember(t *testing.T, db *database.DB, envID, userID string) {
	t.Helper()
	if _, err := db.Exec(`INSERT OR IGNORE INTO environment_members (environment_id, user_id, role, created_at) VALUES (?,?, 'editor', ?)`,
		envID, userID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func createTestEvidence(t *testing.T, db *database.DB, root, engagementID, title string) *database.Evidence {
	t.Helper()
	store := &database.EvidenceStore{Root: root}
	evidence := database.NewEvidenceRecord(engagementID)
	evidence.Kind, evidence.Origin, evidence.Title = database.EvidenceOther, database.EvidenceOriginManual, title
	rel, sum, size, err := store.Save(engagementID, evidence.ID, []byte("evidence for "+title))
	if err != nil {
		t.Fatal(err)
	}
	evidence.StoragePath, evidence.SHA256, evidence.SizeBytes = rel, sum, size
	if err := db.InsertEvidence(evidence); err != nil {
		t.Fatal(err)
	}
	return evidence
}

func TestInvestigationAndEnvironmentResourceAuthorization(t *testing.T) {
	f := newEnvAuthFixture(t)
	adminConv := createOwnedConversation(t, f.db, "admin conversation", f.admin.ID)
	adminEnv, err := f.db.ResolveEnvironmentForConversation(adminConv.ID)
	if err != nil {
		t.Fatal(err)
	}
	adminInv := createAuthInvestigation(t, f.db, adminConv.ID, "", "")
	opConv := createOwnedConversation(t, f.db, "operator conversation", f.operator.ID)
	if err := f.db.AssignResourceToUser(f.operator.ID, "conversation", opConv.ID); err != nil {
		t.Fatal(err)
	}

	// Acceptance 1: the operator cannot read or mutate the admin investigation.
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/investigations/"+adminInv.ID, nil), http.StatusForbidden, "operator read foreign investigation")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPost, "/api/investigations/"+adminInv.ID+"/checks/check-1",
		map[string]string{"status": "fail", "evidence": "foreign"}), http.StatusForbidden, "operator mutate foreign investigation")
	checks, err := f.db.ListInvestigationChecks(adminInv.ID)
	if err != nil || len(checks) != 1 || checks[0].Status != database.CheckStatusPending {
		t.Fatalf("foreign check was mutated: %#v err=%v", checks, err)
	}

	// Acceptance 2: the operator cannot create work inside the admin conversation.
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPost, "/api/investigations", map[string]any{
		"conversation_id": adminConv.ID, "case_id": "AUTH-2", "title": "injected", "budget_tokens": 100,
		"checks": []map[string]any{{"check_id": "c1", "question": "q", "required": true}},
	}), http.StatusForbidden, "operator create in foreign conversation")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPost, "/api/investigations", map[string]any{
		"conversation_id": opConv.ID, "case_id": "AUTH-3", "title": "owned", "budget_tokens": 100,
		"checks": []map[string]any{{"check_id": "c1", "question": "q", "required": true}},
	}), http.StatusOK, "operator create in own conversation")

	// Acceptance 3: the operator cannot attach their conversation to the admin environment until authorized.
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPost, "/api/environments/"+adminEnv.ID+"/conversations",
		map[string]string{"conversation_id": opConv.ID}), http.StatusForbidden, "operator attach to foreign environment")
	addEnvironmentMember(t, f.db, adminEnv.ID, f.operator.ID)
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPost, "/api/environments/"+adminEnv.ID+"/conversations",
		map[string]string{"conversation_id": opConv.ID}), http.StatusOK, "operator attach after membership")

	// The environment RBAC mapping must be reachable and list only accessible environments.
	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodGet, "/api/environments", nil), http.StatusOK, "admin list environments")
	w := serveJSON(t, f.opHTTP, http.MethodGet, "/api/environments", nil)
	wantStatus(t, w, http.StatusOK, "operator list environments")
	var listed struct {
		Environments []*database.Environment `json:"environments"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	foundAdminEnv := false
	for _, env := range listed.Environments {
		if env.ID == adminEnv.ID {
			foundAdminEnv = true
		}
	}
	if !foundAdminEnv {
		t.Fatalf("operator environment list = %+v, want %s", listed.Environments, adminEnv.ID)
	}

	// Membership now grants the environment as a resource path to its work.
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/investigations/"+adminInv.ID, nil), http.StatusOK, "operator read via environment membership")

	// Acceptance 4: legacy evidence retrieval is resource-checked too.
	engagement, err := f.db.CreateEngagement(&database.Engagement{Name: "admin evidence engagement", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	evidence := createTestEvidence(t, f.db, f.evidenceRoot, engagement.ID, "admin evidence")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/evidence/"+evidence.ID, nil), http.StatusForbidden, "operator read foreign evidence")
	if err := f.db.AssignResourceToUser(f.operator.ID, "engagement", engagement.ID); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/evidence/"+evidence.ID, nil), http.StatusOK, "operator read assigned evidence")
}

func TestEnvironmentLifecycleAuthorizationContinuity(t *testing.T) {
	f := newEnvAuthFixture(t)
	project, err := f.db.CreateProject(&database.Project{Name: "lifecycle project"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := f.db.CreateConversation("lifecycle chat", database.ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	env, err := f.db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	inv := createAuthInvestigation(t, f.db, conv.ID, project.ID, "")
	engagement, err := f.db.CreateEngagement(&database.Engagement{Name: "lifecycle engagement", ProjectID: project.ID, Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	evidence := createTestEvidence(t, f.db, f.evidenceRoot, engagement.ID, "lifecycle evidence")
	addEnvironmentMember(t, f.db, env.ID, f.operator.ID)

	if err := f.db.DeleteConversation(conv.ID); err != nil {
		t.Fatal(err)
	}
	// Acceptance 5: accumulated work survives the conversation that produced it.
	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodGet, "/api/investigations/"+inv.ID, nil), http.StatusOK, "admin investigation after conversation delete")
	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodGet, "/api/evidence/"+evidence.ID, nil), http.StatusOK, "admin evidence after conversation delete")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/investigations/"+inv.ID, nil), http.StatusOK, "member investigation after conversation delete")

	if err := f.db.DeleteProject(project.ID); err != nil {
		t.Fatal(err)
	}
	// Acceptance 6: the environment survives project deletion and remains reachable by membership.
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/environments/"+env.ID, nil), http.StatusOK, "member environment after project delete")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/investigations/"+inv.ID, nil), http.StatusOK, "member investigation after project delete")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/evidence/"+evidence.ID, nil), http.StatusOK, "member evidence after project delete")

	// Acceptance 7: unlinking a project does not move the existing investigation.
	project2, err := f.db.CreateProject(&database.Project{Name: "unlink project"})
	if err != nil {
		t.Fatal(err)
	}
	conv2, err := f.db.CreateConversation("unlink chat", database.ConversationCreateMeta{ProjectID: project2.ID})
	if err != nil {
		t.Fatal(err)
	}
	inv2 := createAuthInvestigation(t, f.db, conv2.ID, project2.ID, "")
	originalEnv := inv2.EnvironmentID
	if originalEnv == "" {
		t.Fatal("investigation was not stamped with an environment")
	}
	if err := f.db.SetConversationProjectID(conv2.ID, ""); err != nil {
		t.Fatal(err)
	}
	stored, err := f.db.GetInvestigation(inv2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.EnvironmentID != originalEnv {
		t.Fatalf("investigation environment changed after project unlink: %q -> %q", originalEnv, stored.EnvironmentID)
	}
}

func TestEnvironmentActivityMembershipAndResumeAuthorization(t *testing.T) {
	f := newEnvAuthFixture(t)
	adminConv := createOwnedConversation(t, f.db, "admin activity conversation", f.admin.ID)
	adminEnv, err := f.db.ResolveEnvironmentForConversation(adminConv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`INSERT INTO tool_executions (id, environment_id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES (?,?,?,?,?,?,?,?)`,
		"exec-activity-1", adminEnv.ID, "nmap", "{}", "completed", time.Now().UTC(), adminConv.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	opConv := createOwnedConversation(t, f.db, "operator resume conversation", f.operator.ID)
	if err := f.db.AssignResourceToUser(f.operator.ID, "conversation", opConv.ID); err != nil {
		t.Fatal(err)
	}
	inv := createAuthInvestigation(t, f.db, adminConv.ID, "", "")

	// Durable activity is environment-scoped, not conversation-scoped.
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/environments/"+adminEnv.ID+"/activity", nil), http.StatusForbidden, "operator read foreign activity")
	w := serveJSON(t, f.adminHTTP, http.MethodGet, "/api/environments/"+adminEnv.ID+"/activity", nil)
	wantStatus(t, w, http.StatusOK, "admin read own activity")
	var activity struct {
		Items []*database.EnvironmentActivityItem `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &activity); err != nil {
		t.Fatal(err)
	}
	if len(activity.Items) != 1 || activity.Items[0].ID != "exec-activity-1" {
		t.Fatalf("activity = %+v, want the recorded execution", activity.Items)
	}

	// Membership management is an explicit API, not a side effect of access.
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPost, "/api/environments/"+adminEnv.ID+"/members",
		map[string]string{"user_id": f.operator.ID, "role": "viewer"}), http.StatusForbidden, "operator self-add before membership")
	w = serveJSON(t, f.adminHTTP, http.MethodPost, "/api/environments/"+adminEnv.ID+"/members",
		map[string]string{"user_id": f.operator.ID, "role": "viewer"})
	wantStatus(t, w, http.StatusOK, "admin adds viewer")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/environments/"+adminEnv.ID+"/activity", nil), http.StatusOK, "viewer reads activity")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPost, "/api/environments/"+adminEnv.ID+"/members",
		map[string]string{"user_id": f.admin.ID, "role": "viewer"}), http.StatusForbidden, "viewer cannot manage members")

	// Viewer cannot resume work; editor can.
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPost, "/api/environments/"+adminEnv.ID+"/investigations/"+inv.ID+"/resume",
		map[string]string{"conversation_id": opConv.ID}), http.StatusForbidden, "viewer resume")
	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodPut, "/api/environments/"+adminEnv.ID+"/members/"+f.operator.ID,
		map[string]string{"role": "editor"}), http.StatusOK, "admin promotes editor")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPost, "/api/environments/"+adminEnv.ID+"/investigations/"+inv.ID+"/resume",
		map[string]string{"conversation_id": opConv.ID}), http.StatusOK, "editor resume")
	active, err := f.db.ActiveInvestigationForConversation(opConv.ID)
	if err != nil || active == nil || active.ID != inv.ID {
		t.Fatalf("resumed investigation = %#v err=%v, want %s", active, err, inv.ID)
	}

	// Revocation removes the access path but not the environment or its work.
	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodDelete, "/api/environments/"+adminEnv.ID+"/members/"+f.operator.ID, nil), http.StatusOK, "admin revokes member")
	// While the operator's conversation stays attached it remains a legitimate
	// access path; after detaching, revoking membership removes the last one.
	if err := f.db.DetachConversationFromEnvironment(opConv.ID); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/environments/"+adminEnv.ID+"/activity", nil), http.StatusForbidden, "revoked member activity after detach")
	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodDelete, "/api/environments/"+adminEnv.ID+"/members/"+f.admin.ID, nil), http.StatusBadRequest, "owner cannot be removed")
}
