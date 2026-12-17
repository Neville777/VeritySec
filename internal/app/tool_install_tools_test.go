package app

import (
	"context"
	"strings"
	"testing"

	"veritysec/internal/mcp"
	"veritysec/internal/security"
	"veritysec/internal/toolinstall"

	"go.uber.org/zap"
)

func TestInstallToolRuntimeErrorIsMarkedInfrastructure(t *testing.T) {
	toolinstall.Configure(&toolinstall.Runtime{
		Container: true,
		Image:     "bad image",
		Network:   "host",
		ToolsDir:  t.TempDir(),
		WorkDir:   t.TempDir(),
	})
	t.Cleanup(func() { toolinstall.Configure(nil) })

	server := mcp.NewServer(zap.NewNop())
	registerToolInstallTools(server)
	result, _, err := server.CallTool(context.Background(), "install_tool", map[string]interface{}{
		"command": "subfinder",
		"action":  "install",
	})
	if err != nil || result == nil || !result.IsError || len(result.Content) == 0 {
		t.Fatalf("install_tool result=%+v err=%v", result, err)
	}
	if !strings.Contains(result.Content[0].Text, security.InfrastructureFailureMarker) {
		t.Fatalf("infrastructure marker missing from %q", result.Content[0].Text)
	}
}
