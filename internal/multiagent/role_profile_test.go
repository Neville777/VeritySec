package multiagent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"go.uber.org/zap"

	"veritysec/internal/agent"
	"veritysec/internal/config"
	"veritysec/internal/einomcp"
	"veritysec/internal/mcp"
)

func TestRoleProfileContext(t *testing.T) {
	base := context.Background()
	if got := RoleProfileFromContext(base); got != (RoleProfile{}) {
		t.Fatalf("empty ctx profile = %+v", got)
	}
	if WithRoleProfile(base, RoleProfile{SystemPrompt: "  \n"}) != base {
		t.Fatal("blank profile must leave ctx unchanged")
	}
	ctx := WithRoleProfile(base, RoleProfile{SystemPrompt: " hi ", DisableFrameworkTools: true})
	got := RoleProfileFromContext(ctx)
	if got.SystemPrompt != "hi" || !got.DisableFrameworkTools {
		t.Fatalf("profile = %+v", got)
	}
}

// TestRoleAllowlistLimitsModelToolsCatalogAndToolSearch loads the real environment-continuity role and proves that
// the tool definitions, the deferred catalog and tool_search selection expose only the role's allowlist.
func TestRoleAllowlistLimitsModelToolsCatalogAndToolSearch(t *testing.T) {
	role, err := config.LoadRoleFromFile("../../roles/environment-continuity.yaml")
	if err != nil {
		t.Fatalf("load role: %v", err)
	}
	allowed := map[string]bool{}
	for _, n := range role.Tools {
		allowed[n] = true
	}
	// Register every allowed tool plus offensive/other tools that must stay invisible.
	outOfRole := []string{"nmap", "masscan", "ffuf", "web_fetch", "record_vulnerability", "create_asset", "exec", "webshell_exec"}
	srv := mcp.NewServer(zap.NewNop())
	for _, n := range append(append([]string{}, role.Tools...), outOfRole...) {
		srv.RegisterTool(mcp.Tool{Name: n, Description: n + " tool", ShortDescription: n, InputSchema: map[string]interface{}{"type": "object"}},
			func(context.Context, map[string]interface{}) (*mcp.ToolResult, error) { return &mcp.ToolResult{}, nil })
	}
	ag := agent.NewAgent(&config.OpenAIConfig{APIKey: "k", BaseURL: "http://127.0.0.1:1/v1", Model: "m"}, &config.AgentConfig{MaxIterations: 3}, srv, nil, zap.NewNop(), 3)

	defs := ag.ToolsForRole(role.Tools)
	if len(defs) != len(role.Tools) {
		t.Fatalf("defs = %d, want %d", len(defs), len(role.Tools))
	}
	tools, err := einomcp.ToolsFromDefinitionsWithScope(ag, &einomcp.ConversationHolder{}, defs, nil, nil, nil, "t", nil, nil)
	if err != nil {
		t.Fatalf("bridge: %v", err)
	}
	ctx := context.Background()
	mw := &config.MultiAgentEinoMiddlewareConfig{ToolSearchEnable: true, ToolSearchMinTools: 2, ToolSearchAlwaysVisible: 3}
	outTools, handlers, active, err := prependEinoAgenticMiddlewares(ctx, mw, einoMWMain, tools, nil, "", "conv", "", "", nil)
	if err != nil || !active {
		t.Fatalf("tool_search active=%v err=%v", active, err)
	}
	rc := &adk.ChatModelAgentContext{Tools: outTools}
	for _, h := range handlers {
		_, rc, err = h.BeforeAgent(ctx, rc)
		if err != nil {
			t.Fatalf("BeforeAgent: %v", err)
		}
	}
	var search tool.InvokableTool
	for _, bt := range rc.Tools {
		info, _ := bt.Info(ctx)
		if info.Name == "tool_search" {
			search = bt.(tool.InvokableTool)
			continue
		}
		if !allowed[info.Name] {
			t.Errorf("tool %q is not in the role allowlist", info.Name)
		}
	}
	if search == nil {
		t.Fatal("tool_search not mounted")
	}
	call := func(q string) string {
		b, _ := json.Marshal(map[string]string{"query": q})
		out, err := search.InvokableRun(ctx, string(b))
		if err != nil {
			t.Fatalf("tool_search %q: %v", q, err)
		}
		return out
	}
	catalog := call("catalog")
	for _, n := range outOfRole {
		if strings.Contains(catalog, n) {
			t.Errorf("catalog leaks %q: %s", n, catalog)
		}
	}
	var res struct{ Matches []string }
	sel := "select:" + strings.Join(outOfRole, ",")
	if err := json.Unmarshal([]byte(call(sel)), &res); err != nil || len(res.Matches) != 0 {
		t.Fatalf("out-of-role select returned %v (err %v)", res.Matches, err)
	}
	for _, q := range []string{"nmap", "category:recon port scan", "scan network ports"} {
		_ = json.Unmarshal([]byte(call(q)), &res)
		for _, m := range res.Matches {
			if !allowed[m] {
				t.Errorf("query %q matched out-of-role tool %q", q, m)
			}
		}
	}
	// An in-role deferred tool is still selectable.
	var deferred string
	for _, n := range role.Tools {
		var r struct{ Matches []string }
		if json.Unmarshal([]byte(call("select:"+n)), &r) == nil && len(r.Matches) == 1 {
			deferred = n
			break
		}
	}
	if deferred == "" {
		t.Fatal("no in-role deferred tool could be selected")
	}
}

// TestOpenInvestigationOnlyInContinuityRole: action=open lives on environment_investigations, which the continuity
// role allows and the light-chat role does not.
func TestOpenInvestigationOnlyInContinuityRole(t *testing.T) {
	cont, err := config.LoadRoleFromFile("../../roles/environment-continuity.yaml")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range cont.Tools {
		found = found || n == "environment_investigations"
	}
	if !found || !strings.Contains(cont.SystemPrompt, "action=open") {
		t.Fatalf("continuity role must allow environment_investigations and document action=open (found=%v)", found)
	}
	light, err := config.LoadRoleFromFile("../../roles/light-chat.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range light.Tools {
		if n == "environment_investigations" {
			t.Fatal("light-chat must not expose environment_investigations")
		}
	}
}
