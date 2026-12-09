package multiagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoundReadFileToolResultSmallUnchanged(t *testing.T) {
	const body = "line one\nline two\n"
	if got := boundReadFileToolResult("/tmp/x", body, 12000); got != body {
		t.Fatalf("small result changed: %q", got)
	}
}

func TestBoundReadFileToolResultLargeIsBoundedAndActionable(t *testing.T) {
	body := strings.Repeat("port 22 open ssh\n", 5000)
	got := boundReadFileToolResult("/app/tmp/reduction/conversations/c/trunc/exec-1", body, 12000)
	if len(got) > 12000 {
		t.Fatalf("result length %d exceeds cap", len(got))
	}
	if strings.Contains(got, "<persisted-output>") {
		t.Fatalf("read_file result must not become another pointer: %q", got[:200])
	}
	if !strings.Contains(got, "offset=") || !strings.Contains(got, "limit=200") {
		t.Fatalf("missing offset/limit guidance: %q", got)
	}
	if !strings.Contains(got, "trunc/exec-1") {
		t.Fatalf("missing original file path: %q", got)
	}
}

func TestBoundReadFileToolResultResolvesPointerChain(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.txt")
	inner := filepath.Join(dir, "trunc-1")
	outer := filepath.Join(dir, "clear-1")
	body := strings.Repeat("22/tcp open ssh\n", 3000)
	if err := os.WriteFile(real, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inner, []byte("<persisted-output>Full output saved to: "+real+"</persisted-output>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outer, []byte("<persisted-output>Tool result saved to: "+inner+"\nUse read_file to view</persisted-output>"), 0o600); err != nil {
		t.Fatal(err)
	}
	pointer := "<persisted-output>Tool result saved to: " + outer + "\nUse read_file to view</persisted-output>"

	got := boundReadFileToolResult(outer, pointer, 12000)
	if strings.Contains(got, "<persisted-output>") {
		t.Fatalf("pointer was not resolved: %q", got[:200])
	}
	if !strings.Contains(got, "22/tcp open ssh") {
		t.Fatalf("resolved content missing: %q", got[:200])
	}
	if len(got) > 12000 {
		t.Fatalf("resolved result exceeds cap: %d", len(got))
	}
}

func TestBoundReadFileToolResultMissingArtifactIsExplicit(t *testing.T) {
	pointer := "<persisted-output>Full output saved to: /nonexistent/veritysec/artifact-1</persisted-output>"
	got := boundReadFileToolResult("/nonexistent/veritysec/artifact-1", pointer, 12000)
	if !strings.Contains(got, "Artifact unavailable") {
		t.Fatalf("missing artifact should be reported, got %q", got)
	}
	if !strings.Contains(got, "query_execution_result") {
		t.Fatalf("missing retrieval guidance: %q", got)
	}
}

func TestReadFilePathArg(t *testing.T) {
	if got := readFilePathArg(map[string]interface{}{"file_path": " /tmp/a "}); got != "/tmp/a" {
		t.Fatalf("file_path = %q", got)
	}
	if got := readFilePathArg(nil); got != "" {
		t.Fatalf("nil args = %q", got)
	}
}
