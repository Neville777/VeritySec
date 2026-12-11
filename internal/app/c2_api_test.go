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

func TestC2ManagementThroughRealRouter(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "conversations.db")
	cfg.Database.KnowledgeDBPath = filepath.Join(dir, "knowledge.db")
	cfg.Security.ToolsDir = filepath.Join(dir, "tools")
	cfg.Knowledge.BasePath = filepath.Join(dir, "knowledge_base")
	cfg.Knowledge.Enabled = false
	cfg.Log.Level = "error"
	enabled := true
	cfg.C2.Enabled = &enabled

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
	if _, err := seed.CreateRBACUser("admin", "admin", hash, true, []string{database.RBACSystemRoleAdmin}); err != nil {
		t.Fatal(err)
	}
	seed.Close()

	application, err := New(cfg, logger.New("error", "stdout"), "")
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	t.Cleanup(application.Shutdown)
	if application.c2Manager == nil {
		t.Fatal("C2 manager was not constructed when enabled")
	}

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

	code, profile := call("POST", "/api/c2/profiles", token, map[string]interface{}{
		"name": "lab profile", "userAgent": "Mozilla/5.0", "uris": []string{"/beacon"},
		"bodyTemplate": "{}", "jitterMinMs": 1000, "jitterMaxMs": 2000,
	})
	if code != http.StatusOK {
		t.Fatalf("create profile: %d %v", code, profile)
	}
	profileObj, _ := profile["profile"].(map[string]interface{})
	profileID, _ := profileObj["id"].(string)
	if profileID == "" {
		t.Fatalf("profile has no id: %v", profile)
	}

	code, profiles := call("GET", "/api/c2/profiles", token, nil)
	if code != http.StatusOK {
		t.Fatalf("list profiles: %d %v", code, profiles)
	}
	rows, _ := profiles["profiles"].([]interface{})
	if len(rows) != 1 {
		t.Fatalf("profile not listed: %v", profiles)
	}

	code, listener := call("POST", "/api/c2/listeners", token, map[string]interface{}{
		"name": "lab beacon", "type": "http_beacon", "bind_host": "127.0.0.1", "bind_port": 18080,
		"profile_id": profileID, "callback_host": "127.0.0.1",
	})
	if code != http.StatusOK {
		t.Fatalf("create listener: %d %v", code, listener)
	}
	listenerObj, _ := listener["listener"].(map[string]interface{})
	listenerID, _ := listenerObj["id"].(string)
	if listenerID == "" {
		t.Fatalf("listener has no id: %v", listener)
	}
	if status, _ := listenerObj["status"].(string); status != "stopped" {
		t.Fatalf("listener should be created stopped, got %q", status)
	}
	if _, ok := listener["implant_token"].(string); !ok {
		t.Fatal("listener creation must return the implant token once")
	}

	code, listeners := call("GET", "/api/c2/listeners", token, nil)
	if code != http.StatusOK {
		t.Fatalf("list listeners: %d %v", code, listeners)
	}
	if rows, _ := listeners["listeners"].([]interface{}); len(rows) != 1 {
		t.Fatalf("listener not listed: %v", listeners)
	}

	code, sessions := call("GET", "/api/c2/sessions", token, nil)
	if code != http.StatusOK {
		t.Fatalf("list sessions: %d %v", code, sessions)
	}
	if rows, _ := sessions["sessions"].([]interface{}); len(rows) != 0 {
		t.Fatalf("unexpected sessions: %v", sessions)
	}

	code, oneliner := call("POST", "/api/c2/payloads/oneliner", token, map[string]interface{}{
		"listener_id": listenerID, "kind": "curl_beacon", "host": "127.0.0.1",
	})
	if code != http.StatusOK {
		t.Fatalf("payload oneliner: %d %v", code, oneliner)
	}
	if text, _ := oneliner["oneliner"].(string); text == "" {
		t.Fatalf("oneliner is empty: %v", oneliner)
	}

	code, tasks := call("GET", "/api/c2/tasks", token, nil)
	if code != http.StatusOK {
		t.Fatalf("list tasks: %d %v", code, tasks)
	}

	code, compatibility := call("POST", "/api/c2/payloads/oneliner", token, map[string]interface{}{
		"listener_id": listenerID, "kind": "bash", "host": "127.0.0.1",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("incompatible oneliner should be rejected: %d %v", code, compatibility)
	}
}
