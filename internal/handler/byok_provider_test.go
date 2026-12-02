package handler

import "testing"

func TestNormalizeBYOKProvider(t *testing.T) {
	cases := map[string]string{
		"":                  "openai",
		"  OpenAI ":         "openai",
		"openai_compatible": "openai",
		"claude":            "anthropic",
		"Anthropic":         "anthropic",
		"silkcompute":       "silkcompute",
		"custom":            "custom",
	}
	for in, want := range cases {
		if got := normalizeBYOKProvider(in); got != want {
			t.Errorf("normalizeBYOKProvider(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidBYOKProvider(t *testing.T) {
	for _, p := range []string{"openai", "openrouter", "anthropic", "google", "deepseek", "custom", "silkcompute"} {
		if !validBYOKProvider(p) {
			t.Errorf("expected %q to be accepted", p)
		}
	}
	for _, p := range []string{"", "claude", "openai_compatible", "bogus"} {
		if validBYOKProvider(p) {
			t.Errorf("expected %q to be rejected", p)
		}
	}
}
