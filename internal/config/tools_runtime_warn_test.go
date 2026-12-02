package config

import "testing"

func TestWarnUninstalledToolsContainerized(t *testing.T) {
	tools := []ToolConfig{{Name: "nmap", Command: "nmap", Enabled: true}}
	got := warnUninstalledTools(tools, ToolRuntimeInfo{Containerized: true, Image: "veritysec-tools-does-not-exist:test"})
	if len(got) != 1 || got[0].Name != "nmap" {
		t.Fatalf("tools changed: %+v", got)
	}
}

func TestWarnUninstalledToolsHost(t *testing.T) {
	tools := []ToolConfig{
		{Name: "definitely-missing-cmd", Command: "definitely-missing-cmd-xyz", Enabled: true},
		{Name: "internal", Command: "internal:query_execution_result", Enabled: true},
		{Name: "disabled", Command: "definitely-missing-cmd-xyz", Enabled: false},
	}
	got := warnUninstalledTools(tools, ToolRuntimeInfo{})
	if len(got) != 3 {
		t.Fatalf("tools changed: %+v", got)
	}
}
