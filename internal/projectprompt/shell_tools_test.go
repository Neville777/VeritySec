package projectprompt

import (
	"strings"
	"testing"
)

func TestShellGuidanceSwitchesWithRuntime(t *testing.T) {
	SetShellExecUnavailable(true)
	t.Cleanup(func() { SetShellExecUnavailable(false) })

	block := ShellExecExecuteGuidanceSection()
	if !strings.Contains(block, "NOT available") || !strings.Contains(block, "web_fetch") {
		t.Fatalf("docker guidance missing: %s", block)
	}

	SetShellExecUnavailable(false)
	if normal := ShellExecExecuteGuidanceSection(); !strings.Contains(normal, "use exec for system commands") {
		t.Fatalf("host guidance missing: %s", normal)
	}
}
