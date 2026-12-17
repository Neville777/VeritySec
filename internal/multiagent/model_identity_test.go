package multiagent

import (
	"strings"
	"testing"

	"veritysec/internal/config"
)

func TestModelIdentityInstructionIncludesConfiguredModelWithoutSecret(t *testing.T) {
	cfg := &config.Config{AI: config.AIConfig{Channels: map[string]config.AIChannelConfig{
		"silkcompute": {Name: "Silk Compute", Provider: "silkcompute", Model: "deepseek-v4.1-flash-1214"},
	}}}
	oa := config.OpenAIConfig{
		ChannelID: "silkcompute",
		Provider:  "silkcompute",
		Model:     "deepseek-v4.1-flash-1214",
		APIKey:    "sk-must-not-appear",
	}

	got := ModelIdentityInstruction(cfg, oa)
	for _, want := range []string{
		"## Active model configuration",
		"deepseek-v4.1-flash-1214",
		"silkcompute",
		"Silk Compute",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("identity instruction missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, oa.APIKey) {
		t.Fatalf("identity instruction leaked the API key")
	}
}

func TestModelIdentityInstructionEmptyWithoutModel(t *testing.T) {
	if got := ModelIdentityInstruction(nil, config.OpenAIConfig{Provider: "silkcompute"}); got != "" {
		t.Fatalf("expected empty instruction, got %q", got)
	}
}
