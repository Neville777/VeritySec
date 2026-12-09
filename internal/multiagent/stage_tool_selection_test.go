package multiagent

import "testing"

func TestExecutionControlToolsAreStaticAcrossStages(t *testing.T) {
	old := stageResolver
	defer func() { stageResolver = old }()
	for _, stage := range []string{
		"AUTHORISATION", "RECONNAISSANCE", "ASSET_DISCOVERY", "ENUMERATION",
		"VULNERABILITY_ASSESSMENT", "FINDING_VALIDATION", "IMPACT_ASSESSMENT", "REPORT_GENERATION",
	} {
		stageResolver = func(string) string { return stage }
		visible := stageVisibleToolNames("conv")
		for _, want := range []string{"get_tool_execution", "wait_tool_execution"} {
			if !containsStageTool(visible, want) {
				t.Fatalf("stage %s missing static execution control tool %s: %v", stage, want, visible)
			}
		}
	}
}

func containsStageTool(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
