package config

import "testing"

func TestResolveChannelExpandsEnvCredential(t *testing.T) {
	t.Setenv("SILK_API_KEY", "sk-test-silk")
	cfg := AIConfig{
		DefaultChannel: "silk",
		Channels: map[string]AIChannelConfig{
			"silk": {
				Provider: "silkcompute",
				BaseURL:  "https://api.silkcompute.com/v1",
				APIKey:   "${SILK_API_KEY}",
				Model:    "deepseek-v4.1-flash-1017-uncensored",
			},
		},
	}

	oa, id, ok := cfg.ResolveChannel("silk")
	if !ok || id != "silk" {
		t.Fatalf("ResolveChannel(silk) = (%+v, %q, %v)", oa, id, ok)
	}
	if oa.APIKey != "sk-test-silk" {
		t.Fatalf("resolved APIKey = %q, want expanded value", oa.APIKey)
	}
	if cfg.Channels["silk"].APIKey != "${SILK_API_KEY}" {
		t.Fatalf("stored channel APIKey = %q, want raw placeholder", cfg.Channels["silk"].APIKey)
	}
}

func TestResolveChannelKeepsLiteralCredential(t *testing.T) {
	t.Setenv("SILK_API_KEY", "sk-env")
	cfg := AIConfig{Channels: map[string]AIChannelConfig{"plain": {APIKey: "sk-literal"}}}
	oa, _, ok := cfg.ResolveChannel("plain")
	if !ok || oa.APIKey != "sk-literal" {
		t.Fatalf("resolved APIKey = %q", oa.APIKey)
	}
}

func TestResolveChannelExpandsBaseURLAndModel(t *testing.T) {
	t.Setenv("SILK_BASE", "https://api.silkcompute.com/v1")
	t.Setenv("SILK_MODEL", "deepseek-v4.1-flash-1017-uncensored")
	cfg := AIConfig{Channels: map[string]AIChannelConfig{"s": {APIKey: "k", BaseURL: "${SILK_BASE}", Model: "${SILK_MODEL}"}}}
	oa, _, _ := cfg.ResolveChannel("s")
	if oa.BaseURL != "https://api.silkcompute.com/v1" || oa.Model != "deepseek-v4.1-flash-1017-uncensored" {
		t.Fatalf("resolved base/model = %q / %q", oa.BaseURL, oa.Model)
	}
}

func TestResolveChannelEnvDefaultFallback(t *testing.T) {
	t.Setenv("MISSING_SILK_KEY", "")
	cfg := AIConfig{Channels: map[string]AIChannelConfig{"d": {APIKey: "${MISSING_SILK_KEY:-sk-fallback}"}}}
	oa, _, _ := cfg.ResolveChannel("d")
	if oa.APIKey != "sk-fallback" {
		t.Fatalf("resolved APIKey = %q, want fallback", oa.APIKey)
	}
}

func TestAuditModelEffectiveExpandsEnvCredential(t *testing.T) {
	t.Setenv("AUDIT_KEY", "sk-audit")
	main := OpenAIConfig{Provider: "openai", APIKey: "sk-main"}
	h := HitlConfig{AuditModel: OpenAIConfig{Provider: "silkcompute", BaseURL: "https://x/v1", Model: "m", APIKey: "${AUDIT_KEY}"}}
	if got := h.AuditModelEffective(main).APIKey; got != "sk-audit" {
		t.Fatalf("audit APIKey = %q, want expanded", got)
	}
}

func TestVisionEffectiveExpandsEnvCredential(t *testing.T) {
	t.Setenv("VISION_KEY", "sk-vision")
	v := VisionConfig{APIKey: "${VISION_KEY}", Model: "vl"}
	if got := v.OpenAICfgEffective(OpenAIConfig{}).APIKey; got != "sk-vision" {
		t.Fatalf("vision APIKey = %q, want expanded", got)
	}
}
