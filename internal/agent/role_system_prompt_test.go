package agent

import (
	"strings"
	"testing"
)

func TestRoleSystemInstructionReplacesPentestPersona(t *testing.T) {
	got := RoleSystemInstruction("  You verify stored records.  ")
	if !strings.Contains(got, "Today's date is ") || !strings.HasSuffix(got, "You verify stored records.") {
		t.Fatalf("unexpected instruction: %q", got)
	}
	for _, banned := range []string{"penetration", "Authorization status", "bounty", "exploit", "search_cves", "web_fetch", "attack surface"} {
		if strings.Contains(strings.ToLower(got), strings.ToLower(banned)) {
			t.Errorf("role instruction contains %q: %q", banned, got)
		}
	}
}

// Roles without system_prompt must keep the built-in instruction exactly.
func TestEinoSingleAgentSystemInstructionUnchangedWithoutRolePrompt(t *testing.T) {
	a := setupTestAgent(t)
	if got, want := a.EinoSingleAgentSystemInstruction(), DefaultSingleAgentSystemPrompt(); got != want {
		t.Fatal("built-in instruction changed")
	}
	if !strings.Contains(DefaultSingleAgentSystemPrompt(), "autonomous penetration testing") {
		t.Fatal("built-in persona text unexpectedly changed")
	}
}
