package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestRoleSystemPromptYAMLRoundTrip(t *testing.T) {
	in := RoleConfig{Name: "r", Description: "d", SystemPrompt: "line one\nline two", DisableFrameworkTools: true, Tools: []string{"a"}, Enabled: true}
	b, err := yaml.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out RoleConfig
	if err := yaml.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.SystemPrompt != in.SystemPrompt || !out.DisableFrameworkTools {
		t.Fatalf("round trip lost fields: %+v", out)
	}
	// Existing roles do not serialize the new fields.
	b, _ = yaml.Marshal(RoleConfig{Name: "x", Enabled: true})
	if strings.Contains(string(b), "system_prompt") || strings.Contains(string(b), "disable_framework_tools") {
		t.Fatalf("empty fields must be omitted: %s", b)
	}
}

func TestLoadRoleFromFileReadsSystemPrompt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.yaml")
	if err := os.WriteFile(p, []byte("name: r\ndescription: d\nenabled: true\ndisable_framework_tools: true\nsystem_prompt: |\n  hello\n  world\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := LoadRoleFromFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if r.SystemPrompt != "hello\nworld\n" || !r.DisableFrameworkTools {
		t.Fatalf("role = %+v", r)
	}
}

func TestEnvironmentContinuityRoleFile(t *testing.T) {
	roles, err := LoadRolesFromDir("../../roles")
	if err != nil {
		t.Fatal(err)
	}
	r, ok := roles["environment-continuity"]
	if !ok {
		t.Fatal("environment-continuity role not loaded")
	}
	if !r.Enabled || r.Description == "" || !r.DisableFrameworkTools {
		t.Fatalf("role = %+v", r)
	}
	want := map[string]bool{"environment_activity": true, "environment_context": true, "environment_investigations": true,
		"environment_policy": true, "environment_capabilities": true, "investigation_status": true, "investigation_check": true,
		"get_tool_execution": true, "read_evidence": true, "link_hypothesis_evidence": true}
	if len(r.Tools) != len(want) {
		t.Fatalf("tools = %v", r.Tools)
	}
	for _, n := range r.Tools {
		if !want[n] {
			t.Errorf("unexpected tool %q in allowlist", n)
		}
	}
	p := strings.ToLower(r.SystemPrompt)
	for _, banned := range []string{"penetration", "authoriz", "bounty", "exploit the", "ignore scope", "disregard"} {
		if strings.Contains(p, banned) {
			t.Errorf("system_prompt contains %q", banned)
		}
	}
	for _, must := range []string{"environment_activity", "get_tool_execution", "read_evidence", "investigation_check", "never invent"} {
		if !strings.Contains(p, must) {
			t.Errorf("system_prompt missing %q", must)
		}
	}
	// Other roles are untouched by the new fields.
	for name, o := range roles {
		if name != "environment-continuity" && name != "light-chat" && (o.SystemPrompt != "" || o.DisableFrameworkTools) {
			t.Errorf("role %s unexpectedly sets the new fields", name)
		}
	}
}

// light-chat is the tiny light-phase role: its own short prompt, no MCP tools, no framework tools, no pentest persona.
func TestLightChatRoleFile(t *testing.T) {
	r, err := LoadRoleFromFile("../../roles/light-chat.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "light-chat" || !r.Enabled || !r.DisableFrameworkTools || len(r.Tools) != 0 || r.UserPrompt != "" {
		t.Fatalf("role = %+v", r)
	}
	p := strings.ToLower(r.SystemPrompt)
	if len(p) > 1200 || !strings.Contains(p, "start_investigation") || strings.Contains(p, "penetration") {
		t.Fatalf("unexpected light prompt (%d chars): %s", len(p), r.SystemPrompt)
	}
}
