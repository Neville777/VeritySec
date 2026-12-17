package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestToolsDirMountsWritableWithPath(t *testing.T) {
	d := tempDir(t)
	tools := filepath.Join(d, "tools")
	if err := os.MkdirAll(filepath.Join(tools, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := BuildRunArgs(Options{
		Image: "img", Network: "none", Memory: "512m", PidsLimit: 64,
		WorkDir: d, ToolsDir: tools, Argv: []string{"nmap"},
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, tools+":"+toolsMount+":rw") {
		t.Fatalf("tools dir not mounted rw: %s", joined)
	}
	if !strings.Contains(joined, "PATH="+toolsMount+"/bin:") {
		t.Fatalf("tools dir not first on PATH: %s", joined)
	}
	if !strings.Contains(joined, "/opt/tools/venv/bin") {
		t.Fatalf("tools venv not on PATH: %s", joined)
	}
	if !strings.Contains(joined, "GOBIN="+toolsMount+"/bin") || !strings.Contains(joined, "PIPX_HOME=") {
		t.Fatalf("installer env missing: %s", joined)
	}
	if !strings.Contains(joined, "--user ") {
		t.Fatalf("installs should run as the host user: %s", joined)
	}
}

func TestToolsDirValidation(t *testing.T) {
	d := tempDir(t)
	for name, dir := range map[string]string{
		"relative": "tools",
		"missing":  filepath.Join(d, "nope"),
		"colon":    filepath.Join(d, "a:b"),
	} {
		if _, err := BuildRunArgs(Options{
			Image: "img", Network: "none", Memory: "1g", PidsLimit: 32,
			WorkDir: d, ToolsDir: dir, Argv: []string{"nmap"},
		}); err == nil {
			t.Fatalf("%s: expected error", name)
		}
	}
}
