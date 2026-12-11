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

func TestWorkMemoryThroughRealRouter(t *testing.T) {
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
		if token == "" {
			t.Fatalf("login %s returned no token", username)
		}
		return token
	}
	step := func(token, method, path string, body interface{}, want int) map[string]interface{} {
		t.Helper()
		code, out := call(method, path, token, body)
		if code != want {
			t.Fatalf("%s %s: got %d want %d body=%v", method, path, code, want, out)
		}
		return out
	}
	stringField := func(out map[string]interface{}, key string) string {
		t.Helper()
		v, _ := out[key].(string)
		if v == "" {
			t.Fatalf("missing field %q in %v", key, out)
		}
		return v
	}

	admin := login("admin", "Acceptance2026!")
	outsider := login("outsider", "Outsider2026!")

	envID := stringField(step(admin, "POST", "/api/environments", map[string]string{"name": "work memory"}, http.StatusCreated), "id")
	if code, out := call("GET", "/api/environments/"+envID+"/objectives", outsider, nil); code != http.StatusForbidden {
		t.Fatalf("outsider read objective list: %d %v", code, out)
	}

	objective := step(admin, "POST", "/api/environments/"+envID+"/objectives", map[string]interface{}{
		"title": "Assess Acme external surface", "description": "map reachable services",
	}, http.StatusOK)["objective"].(map[string]interface{})
	objectiveID := stringFieldFrom(objective, "id")

	recon := step(admin, "POST", "/api/environments/"+envID+"/work-items", map[string]interface{}{
		"objective_id": objectiveID, "title": "Enumerate subdomains", "kind": "investigation",
	}, http.StatusOK)["work_item"].(map[string]interface{})
	reconID := stringFieldFrom(recon, "id")
	verify := step(admin, "POST", "/api/environments/"+envID+"/work-items", map[string]interface{}{
		"objective_id": objectiveID, "title": "Verify exposed admin panel", "kind": "verification",
		"dependencies": []string{reconID},
	}, http.StatusOK)["work_item"].(map[string]interface{})
	verifyID := stringFieldFrom(verify, "id")

	first := stringField(step(admin, "POST", "/api/conversations", map[string]string{"title": "chat A"}, http.StatusOK), "id")
	second := stringField(step(admin, "POST", "/api/conversations", map[string]string{"title": "chat B"}, http.StatusOK), "id")
	step(admin, "POST", "/api/environments/"+envID+"/conversations", map[string]string{"conversation_id": first}, http.StatusOK)
	step(admin, "POST", "/api/environments/"+envID+"/conversations", map[string]string{"conversation_id": second}, http.StatusOK)

	step(admin, "POST", "/api/environments/"+envID+"/work-items/"+verifyID+"/claim", map[string]string{"conversation_id": first}, http.StatusConflict)
	step(admin, "POST", "/api/environments/"+envID+"/work-items/"+reconID+"/claim", map[string]string{"conversation_id": first}, http.StatusOK)
	step(admin, "POST", "/api/environments/"+envID+"/work-items/"+reconID+"/claim", map[string]string{"conversation_id": second}, http.StatusConflict)
	step(admin, "POST", "/api/environments/"+envID+"/work-items/"+reconID+"/complete", map[string]interface{}{
		"conversation_id": first, "result": "12 subdomains, 4 services", "evidence_ids": []string{"evidence-1"},
	}, http.StatusOK)

	readyOut := step(admin, "GET", "/api/environments/"+envID+"/work-items?ready=1", "", http.StatusOK)
	ready, _ := readyOut["work_items"].([]interface{})
	if len(ready) != 1 {
		t.Fatalf("ready work after completion = %v, want only the dependent item", readyOut)
	}
	if item, _ := ready[0].(map[string]interface{}); item["id"] != verifyID {
		t.Fatalf("unexpected ready item: %v", ready[0])
	}

	continuation := step(admin, "GET", "/api/environments/"+envID+"/work-items/"+reconID+"?conversation_id="+second, "", http.StatusOK)
	item, _ := continuation["work_item"].(map[string]interface{})
	if item["status"] != "done" || item["result_summary"] != "12 subdomains, 4 services" {
		t.Fatalf("second conversation cannot see the durable result: %v", continuation)
	}
	events, _ := continuation["events"].([]interface{})
	if len(events) == 0 {
		t.Fatalf("second conversation cannot see the work timeline: %v", continuation)
	}

	step(admin, "POST", "/api/environments/"+envID+"/work-items/"+verifyID+"/claim", map[string]string{"conversation_id": second}, http.StatusOK)

	pack := step(admin, "GET", "/api/environments/"+envID+"/retrieve?kinds=work&token_budget=400&purpose=resume", "", http.StatusOK)
	items, _ := pack["items"].([]interface{})
	if len(items) == 0 {
		t.Fatalf("retrieval returned no work: %v", pack)
	}
	for _, raw := range items {
		entry, _ := raw.(map[string]interface{})
		if entry["provenance"] == "" {
			t.Fatalf("retrieved item lacks provenance: %v", entry)
		}
	}
	if budget, _ := pack["token_budget"].(float64); budget != 400 {
		t.Fatalf("retrieval ignored the caller's token budget: %v", pack["token_budget"])
	}
	if estimated, _ := pack["estimated_tokens"].(float64); estimated > 400 {
		t.Fatalf("retrieval exceeded its budget: %v", estimated)
	}

	step(admin, "GET", "/api/environments/"+envID+"/audit/verify", "", http.StatusOK)
	if code, out := call("GET", "/api/environments/"+envID+"/retrieve?kinds=work", outsider, nil); code != http.StatusForbidden {
		t.Fatalf("outsider retrieval: %d %v", code, out)
	}
}

func stringFieldFrom(out map[string]interface{}, key string) string {
	v, _ := out[key].(string)
	return v
}
