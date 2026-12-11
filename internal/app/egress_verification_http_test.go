package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/logger"
	"veritysec/internal/security"

	"go.uber.org/zap"
)

func TestEgressVerificationsThroughRealRouter(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "conversations.db")
	cfg.Database.KnowledgeDBPath = filepath.Join(dir, "knowledge.db")
	cfg.Security.ToolsDir = filepath.Join(dir, "tools")
	cfg.Knowledge.BasePath = filepath.Join(dir, "knowledge_base")
	cfg.Knowledge.Enabled = false
	cfg.Log.Level = "error"

	seed, err := database.NewDB(cfg.Database.Path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.BootstrapRBAC("", security.PermissionCatalog); err != nil {
		t.Fatal(err)
	}
	for _, user := range []struct{ name, role, password string }{
		{"admin", database.RBACSystemRoleAdmin, "Acceptance2026!"},
		{"outsider", database.RBACSystemRoleOperator, "Outsider2026!"},
	} {
		hash, err := security.HashPassword(user.password)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := seed.CreateRBACUser(user.name, user.name, hash, true, []string{user.role}); err != nil {
			t.Fatal(err)
		}
	}
	seed.Close()

	application, err := New(cfg, logger.New("error", "stdout"), "")
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	t.Cleanup(application.Shutdown)

	call := func(method, path, token string, body interface{}) (int, map[string]interface{}) {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		application.router.ServeHTTP(rec, req)
		out := map[string]interface{}{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	login := func(username, password string) string {
		t.Helper()
		code, out := call("POST", "/api/auth/login", "", map[string]string{"username": username, "password": password})
		if code != http.StatusOK {
			t.Fatalf("login %s: %d %v", username, code, out)
		}
		token, _ := out["token"].(string)
		return token
	}
	admin := login("admin", "Acceptance2026!")
	outsider := login("outsider", "Outsider2026!")

	code, created := call("POST", "/api/environments", admin, map[string]string{"name": "egress evidence"})
	if code != http.StatusCreated {
		t.Fatalf("create env: %d %v", code, created)
	}
	envID, _ := created["id"].(string)
	code, other := call("POST", "/api/environments", admin, map[string]string{"name": "other env"})
	if code != http.StatusCreated {
		t.Fatalf("create other env: %d %v", code, other)
	}
	otherID, _ := other["id"].(string)

	writer, err := database.NewDB(cfg.Database.Path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	if err := writer.PinExecutionEgress(database.ExecutionEgressPin{
		ExecutionID: "exec-http-1", EnvironmentID: envID, ToolName: "nmap", ProfileName: "lab", ProfileVersion: 2, Runtime: "docker",
		SnapshotJSON: `{"profile_name":"lab","profile_version":2,"runtime":"docker","image":"img","network":"host"}`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := writer.PinExecutionEgress(database.ExecutionEgressPin{
		ExecutionID: "exec-other", EnvironmentID: otherID, ToolName: "curl", ProfileName: "lab", ProfileVersion: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := writer.RecordEgressVerification(&database.EgressVerification{
		ExecutionID: "exec-http-1", EnvironmentID: envID, ProfileName: "lab", ProfileVersion: 2,
		Status: database.EgressVerificationVerified, Method: "docker-curl", ObservedIP: "203.0.113.77",
	}); err != nil {
		t.Fatal(err)
	}

	code, list := call("GET", "/api/environments/"+envID+"/egress/verifications", admin, nil)
	if code != http.StatusOK {
		t.Fatalf("verifications list: %d %v", code, list)
	}
	items, _ := list["verifications"].([]interface{})
	if len(items) != 1 {
		t.Fatalf("expected one verification: %v", list)
	}
	item := items[0].(map[string]interface{})
	if item["observed_ip"] != "203.0.113.77" || item["status"] != "verified" || item["execution_id"] != "exec-http-1" {
		t.Fatalf("unexpected verification: %v", item)
	}
	code, filtered := call("GET", "/api/environments/"+envID+"/egress/verifications?execution_id=exec-http-1", admin, nil)
	if code != http.StatusOK {
		t.Fatalf("filtered list: %d %v", code, filtered)
	}
	if got, _ := filtered["verifications"].([]interface{}); len(got) != 1 {
		t.Fatalf("filtered list: %v", filtered)
	}
	code, empty := call("GET", "/api/environments/"+envID+"/egress/verifications?execution_id=exec-other", admin, nil)
	if code != http.StatusOK {
		t.Fatalf("filtered empty: %d %v", code, empty)
	}
	if got, _ := empty["verifications"].([]interface{}); len(got) != 0 {
		t.Fatalf("cross-environment verification leaked: %v", empty)
	}

	code, detail := call("GET", "/api/environments/"+envID+"/executions/exec-http-1/egress", admin, nil)
	if code != http.StatusOK {
		t.Fatalf("execution egress: %d %v", code, detail)
	}
	pin, _ := detail["pin"].(map[string]interface{})
	if pin == nil || pin["profile_version"].(float64) != 2 || pin["runtime"] != "docker" {
		t.Fatalf("unexpected pin: %v", detail)
	}
	if vers, _ := detail["verifications"].([]interface{}); len(vers) != 1 {
		t.Fatalf("execution verifications: %v", detail)
	}
	code, foreign := call("GET", "/api/environments/"+envID+"/executions/exec-other/egress", admin, nil)
	if code != http.StatusNotFound {
		t.Fatalf("foreign execution pin: %d %v", code, foreign)
	}

	if code, out := call("GET", "/api/environments/"+envID+"/egress/verifications", outsider, nil); code != http.StatusForbidden {
		t.Fatalf("outsider list: %d %v", code, out)
	}
	if code, out := call("GET", "/api/environments/"+envID+"/executions/exec-http-1/egress", outsider, nil); code != http.StatusForbidden {
		t.Fatalf("outsider execution egress: %d %v", code, out)
	}
}
