package mcp

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCompletedExecutionSurvivesArtifactRetrievalFailure(t *testing.T) {
	service := NewExecutionService(nil, nil)
	service.ConfigureToolResultSpillRoot(t.TempDir())
	full := `Nmap scan report for 62.12.115.253
Host is up.
22/tcp  open  ssh     OpenSSH 8.2p1
80/tcp  open  http    nginx 1.18.0
443/tcp open  ssl/http nginx 1.18.0
Nmap done: 1 IP address (1 host up) scanned in 10.00 seconds
` + strings.Repeat("Not shown: 1 filtered tcp port (no-response)\n", 60)
	handle, err := service.Submit(context.Background(), ExecutionRequest{
		ToolName: "nmap",
		Run: func(context.Context) (*ToolResult, error) {
			return &ToolResult{Content: []Content{{Type: "text", Text: full}}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := service.Wait(context.Background(), handle.ID, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	text := ToolResultPlainText(snap.Execution.Result)
	if !strings.Contains(text, "<result-summary>") || !strings.Contains(text, handle.ID) {
		t.Fatalf("execution result is not a summary with its ID: %s", text[:300])
	}
	path := extractTestArtifactPath(text)
	if path == "" {
		t.Fatalf("summary has no raw artifact path: %s", text)
	}
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), "22/tcp") {
		t.Fatalf("raw artifact missing: %v", err)
	}

	// Losing the artifact must not lose the completed execution or turn it into a rerun.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	after, err := service.Get(handle.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Execution.Status != ToolExecutionStatusCompleted {
		t.Fatalf("status changed after artifact loss: %s", after.Execution.Status)
	}
	afterText := ToolResultPlainText(after.Execution.Result)
	if !strings.Contains(afterText, "<result-summary>") || !strings.Contains(afterText, handle.ID) {
		t.Fatalf("summary changed after artifact loss: %s", afterText[:200])
	}
}

func extractTestArtifactPath(text string) string {
	const marker = "saved to: "
	i := strings.Index(text, marker)
	if i < 0 {
		return ""
	}
	rest := text[i+len(marker):]
	if j := strings.IndexAny(rest, "\r\n<"); j >= 0 {
		rest = rest[:j]
	}
	return strings.TrimSpace(rest)
}
