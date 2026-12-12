package config

import (
	"math"
	"testing"
)

func testAI() AIConfig {
	return AIConfig{
		DefaultChannel: "a",
		Channels: map[string]AIChannelConfig{
			"a":    {Model: "claude-opus-5-5"},
			"free": {Model: "DeepSeek V4.1 Flash"},
		},
		Pricing: map[string]ModelPricing{
			"claude-opus-5-5":   {InputUSDPerMillion: 4, OutputUSDPerMillion: 20, CachedInputUSDPerMillion: 0.2},
			"claude-sonnet-5-5": {InputUSDPerMillion: 2, OutputUSDPerMillion: 10},
			"free":              {Free: true, Note: "FreeModel plan"},
			"noted-zero":        {Note: "promo"},
			"typo-zero":         {},
		},
	}
}

func TestLookupPricingRules(t *testing.T) {
	ai := testAI()
	for _, m := range []string{"claude-opus-5-5", "  claude-opus-5-5 ", "CLAUDE-OPUS-5-5"} {
		if _, k, ok := ai.LookupPricing(m); !ok || k != "claude-opus-5-5" {
			t.Fatalf("%q: %v %v", m, k, ok)
		}
	}
	if _, k, ok := ai.LookupPricing("deepseek v4.1 flash"); !ok || k != "free" {
		t.Fatalf("channel-id match: %v %v", k, ok)
	}
	if _, _, ok := ai.LookupPricing("glm-5.3-flash-uncensored"); ok {
		t.Fatal("unknown model must not match")
	}
}

func approx(a, b float64) bool { return math.Abs(a-b) < 1e-12 }

func TestCostForCall(t *testing.T) {
	ai := testAI()
	// 1000 prompt (400 cached), 500 completion on opus: 600*4/1e6 + 400*0.2/1e6 + 500*20/1e6
	c := ai.CostForCall("claude-opus-5-5", 1000, 500, 400, nil)
	want := 600*4.0/1e6 + 400*0.2/1e6 + 500*20.0/1e6
	if c.Source != CostSourceComputed || c.USD == nil || !approx(*c.USD, want) || c.InputRate != 4 || c.OutputRate != 20 || c.CachedRate != 0.2 {
		t.Fatalf("computed: %+v", c)
	}
	// default cached rate is 10% of input
	c = ai.CostForCall("claude-sonnet-5-5", 1000, 0, 1000, nil)
	if c.CachedRate != 0.2 || !approx(*c.USD, 1000*0.2/1e6) {
		t.Fatalf("sonnet cached: %+v", c)
	}
	// provider cost wins; nothing computed is added
	p := 0.5
	c = ai.CostForCall("claude-opus-5-5", 1000, 500, 0, &p)
	if c.Source != CostSourceProvider || *c.USD != 0.5 {
		t.Fatalf("provider: %+v", c)
	}
	// free (flag, and zero prices with a note) is a deliberate 0
	for _, m := range []string{"free", "noted-zero"} {
		c = ai.CostForCall(m, 1e6, 1e6, 0, nil)
		if c.Source != CostSourceFree || c.USD == nil || *c.USD != 0 {
			t.Fatalf("%s: %+v", m, c)
		}
	}
	// unpriced is unknown (nil), never 0; a zero entry without note/free is also unpriced
	for _, m := range []string{"glm-5.3-flash-uncensored", "typo-zero"} {
		c = ai.CostForCall(m, 1000, 1000, 0, nil)
		if c.Source != CostSourceUnpriced || c.USD != nil {
			t.Fatalf("%s: %+v", m, c)
		}
	}
}

func TestResolveChannelSetsChannelID(t *testing.T) {
	ai := testAI()
	oa, id, ok := ai.ResolveChannel("free")
	if !ok || id != "free" || oa.ChannelID != "free" {
		t.Fatalf("%+v %s %v", oa, id, ok)
	}
}
