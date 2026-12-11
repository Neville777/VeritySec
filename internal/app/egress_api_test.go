package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/logger"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"
	"veritysec/internal/security"

	"go.uber.org/zap"
)

func TestEnvironmentEgressThroughRealRouter(t *testing.T) {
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
	code, created := call("POST", "/api/environments", admin, map[string]string{"name": "egress env"})
	if code != http.StatusCreated {
		t.Fatalf("create environment: %d %v", code, created)
	}
	envID, _ := created["id"].(string)

	code, empty := call("GET", "/api/environments/"+envID+"/egress", admin, nil)
	if code != http.StatusOK || empty["egress"] != nil {
		t.Fatalf("new environment egress: %d %v", code, empty)
	}
	code, invalid := call("PUT", "/api/environments/"+envID+"/egress", admin, map[string]string{"proxy_url": "ftp://127.0.0.1:21"})
	if code != http.StatusBadRequest {
		t.Fatalf("invalid proxy accepted: %d %v", code, invalid)
	}
	code, saved := call("PUT", "/api/environments/"+envID+"/egress", admin, map[string]interface{}{
		"name": "lab", "proxy_url": "socks5://operator:secret@127.0.0.1:1080",
		"dns_resolver": "1.1.1.1", "callback_host": "lab.example", "notes": "rotate weekly",
	})
	if code != http.StatusOK {
		t.Fatalf("save egress: %d %v", code, saved)
	}
	profile, _ := saved["egress"].(map[string]interface{})
	if profile["proxy_url"] != "socks5://operator:secret@127.0.0.1:1080" || profile["version"].(float64) != 1 {
		t.Fatalf("unexpected egress: %v", saved)
	}
	code, badExpected := call("PUT", "/api/environments/"+envID+"/egress", admin, map[string]interface{}{
		"proxy_url": "socks5://127.0.0.1:1081", "if_version": 1, "expected_ips": []string{"not-an-ip"},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("invalid expected IP accepted: %d %v", code, badExpected)
	}
	code, withExpected := call("PUT", "/api/environments/"+envID+"/egress", admin, map[string]interface{}{
		"name": "lab", "proxy_url": "socks5://operator:secret@127.0.0.1:1080",
		"expected_ips": []string{"203.0.113.7", "198.51.100.0/24"}, "if_version": 1,
	})
	if code != http.StatusOK {
		t.Fatalf("save expected ips: %d %v", code, withExpected)
	}
	updated, _ := withExpected["egress"].(map[string]interface{})
	if expected, _ := updated["expected_ips"].([]interface{}); len(expected) != 2 || expected[0] != "203.0.113.7" {
		t.Fatalf("expected ips not stored: %v", withExpected)
	}
	if updated["proxy_url"] != "socks5://operator:secret@127.0.0.1:1080" {
		t.Fatalf("proxy changed unexpectedly: %v", withExpected)
	}
	code, conflict := call("PUT", "/api/environments/"+envID+"/egress", admin, map[string]interface{}{
		"proxy_url": "socks5://127.0.0.1:1081", "if_version": 99,
	})
	if code != http.StatusConflict {
		t.Fatalf("stale egress version: %d %v", code, conflict)
	}
	if code, out := call("GET", "/api/environments/"+envID+"/egress", outsider, nil); code != http.StatusForbidden {
		t.Fatalf("outsider read egress: %d %v", code, out)
	}
	code, audit := call("GET", "/api/environments/"+envID+"/audit", admin, nil)
	if code != http.StatusOK {
		t.Fatalf("audit: %d %v", code, audit)
	}
	events, _ := audit["events"].([]interface{})
	sawEgress := false
	for _, raw := range events {
		event, _ := raw.(map[string]interface{})
		if event["event_type"] == "egress.configured" {
			sawEgress = true
		}
	}
	if !sawEgress {
		t.Fatalf("egress update was not audited: %v", events)
	}
	if code, out := call("DELETE", "/api/environments/"+envID+"/egress", admin, nil); code != http.StatusOK {
		t.Fatalf("delete egress: %d %v", code, out)
	}
	if _, out := call("GET", "/api/environments/"+envID+"/egress", admin, nil); out["egress"] != nil {
		t.Fatalf("egress survived delete: %v", out)
	}
}

func TestEgressProfileReachesDispatchContextAndToolView(t *testing.T) {
	db, server, ctxFor := environmentToolServer(t)
	user, conversation := newToolUser(t, db, "egress-user")
	env, err := db.CreateEnvironment(user.ID, "egress dispatch", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AttachConversationToEnvironment(conversation.ID, env.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertEnvironmentEgress(&database.EnvironmentEgress{
		EnvironmentID: env.ID, Name: "lab", ProxyURL: "socks5://user:secret@127.0.0.1:1080",
	}, user.ID, 0); err != nil {
		t.Fatal(err)
	}
	ctx := ctxFor(user, conversation, map[string]bool{"project:read": true, "project:write": true}, database.RBACScopeAll)
	ctx, ref := mcp.WithResolvedEnvironment(ctx)
	if err := authorizeEnvironmentToolUse(ctx, db, "nmap", nil); err != nil {
		t.Fatalf("authorize: %v", err)
	}
	if ref.ID != env.ID || ref.EgressProxy != "socks5://user:secret@127.0.0.1:1080" || ref.EgressProfile != "lab" {
		t.Fatalf("egress did not reach dispatch: %+v", ref)
	}
	events, err := db.ListEnvironmentAudit(env.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	sawApplied := false
	for _, event := range events {
		if event.EventType == "egress.resolved" && event.Subject == "nmap" {
			sawApplied = true
		}
	}
	if !sawApplied {
		t.Fatalf("egress use was not audited: %+v", events)
	}

	result, _, err := server.CallTool(ctxFor(user, conversation, map[string]bool{"project:read": true, "project:write": true}, database.RBACScopeAll), builtin.ToolEnvironmentEgress, nil)
	if err != nil || result.IsError {
		t.Fatalf("environment_egress: %v %s", err, toolText(result))
	}
	body := toolText(result)
	if !strings.Contains(body, "socks5://user:***@127.0.0.1:1080") || strings.Contains(body, "secret") {
		t.Fatalf("egress tool leaked or hid the wrong details: %s", body)
	}
	if !strings.Contains(body, "proxychains4") {
		t.Fatalf("egress tool should explain raw-socket tools: %s", body)
	}
}

func TestEgressProfilesAreEnvironmentScoped(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "egress.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	owner, err := db.CreateRBACUser("owner", "Owner", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	member, err := db.CreateRBACUser("member", "Member", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("member chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.CreateEnvironment(owner.ID, "private egress", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertEnvironmentEgress(&database.EnvironmentEgress{EnvironmentID: env.ID, ProxyURL: "socks5://127.0.0.1:1080"}, owner.ID, 0); err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(member.ID, member.Username, database.RBACScopeAll, map[string]bool{"project:read": true})
	ctx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), conv.ID), principal)
	ctx, ref := mcp.WithResolvedEnvironment(ctx)
	if err := authorizeEnvironmentToolUse(ctx, db, "nmap", nil); err != nil {
		t.Fatalf("unattached member conversation must resolve to its own environment: %v", err)
	}
	if ref.ID == env.ID {
		t.Fatalf("unrelated conversation used another user's environment: %+v", ref)
	}
}
