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

func TestCapabilityLifecycleThroughRealRouter(t *testing.T) {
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
	hash, err := security.HashPassword("Acceptance2026!")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seed.CreateRBACUser("admin", "admin", hash, true, []string{"admin"}); err != nil {
		t.Fatal(err)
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

	code, login := call("POST", "/api/auth/login", "", map[string]string{"username": "admin", "password": "Acceptance2026!"})
	if code != http.StatusOK {
		t.Fatalf("login: %d %v", code, login)
	}
	token, _ := login["token"].(string)
	if token == "" {
		t.Fatalf("login returned no token: %v", login)
	}

	code, created := call("POST", "/api/environments", token, map[string]string{"name": "router capability acceptance"})
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("create environment: %d %v", code, created)
	}
	envID, _ := created["id"].(string)
	if envID == "" {
		t.Fatalf("environment id missing: %v", created)
	}
	capPath := "/api/environments/" + envID + "/capabilities/nmap"

	step := func(method, path string, body interface{}, want int) map[string]interface{} {
		t.Helper()
		code, out := call(method, path, token, body)
		if code != want {
			t.Fatalf("%s %s: got %d want %d body=%v", method, path, code, want, out)
		}
		return out
	}
	capState := func(out map[string]interface{}, want string) {
		t.Helper()
		c, _ := out["capability"].(map[string]interface{})
		if c == nil || c["state"] != want {
			t.Fatalf("capability state = %v, want %s", c, want)
		}
	}

	out := step("POST", "/api/environments/"+envID+"/capabilities", map[string]interface{}{
		"tool_name": "nmap", "source": "builtin", "implementation": "builtin:nmap", "manifest_hash": "sha256:router-test",
	}, http.StatusOK)
	capState(out, "discovered")
	step("POST", capPath+"/install", "{}", http.StatusOK)
	capState(step("POST", capPath+"/validate", "{}", http.StatusOK), "validating")
	capState(step("POST", capPath+"/validate", map[string]interface{}{"passed": true, "detail": "router acceptance"}, http.StatusOK), "unverified")
	step("POST", capPath+"/activate", "{}", http.StatusConflict)
	capState(step("POST", capPath+"/promote", "{}", http.StatusOK), "verified")
	capState(step("POST", capPath+"/approve", map[string]interface{}{"note": "approved"}, http.StatusOK), "approved")
	capState(step("POST", capPath+"/activate", "{}", http.StatusOK), "active")
	capState(step("POST", capPath+"/quarantine", map[string]interface{}{"reason": "test"}, http.StatusOK), "quarantined")
	capState(step("POST", capPath+"/restore", "{}", http.StatusOK), "active")
	capState(step("POST", capPath+"/revoke", map[string]interface{}{"reason": "test"}, http.StatusOK), "revoked")

	history := step("GET", capPath+"/history", nil, http.StatusOK)
	rows, _ := history["history"].([]interface{})
	if len(rows) != 10 {
		t.Fatalf("history rows = %d, want 10", len(rows))
	}
	verify := step("GET", "/api/environments/"+envID+"/audit/verify", nil, http.StatusOK)
	if verify["ok"] != true {
		t.Fatalf("audit verify = %v", verify)
	}
}
