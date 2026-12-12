package multiagent

import (
	"database/sql"
	"math"
	"path/filepath"
	"testing"

	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"

	"veritysec/internal/config"
	"veritysec/internal/database"
)

type storedCall struct {
	model, provider, channel, source sql.NullString
	cost, rin, rout, rcached         sql.NullFloat64
}

func readCalls(t *testing.T, db *database.DB) []storedCall {
	t.Helper()
	rows, err := db.Query(`SELECT model, provider, channel_id, cost_source, cost_usd, rate_input_usd_per_million, rate_output_usd_per_million, rate_cached_usd_per_million FROM model_call_usage ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []storedCall
	for rows.Next() {
		var c storedCall
		if err := rows.Scan(&c.model, &c.provider, &c.channel, &c.source, &c.cost, &c.rin, &c.rout, &c.rcached); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func costTestAI() config.AIConfig {
	return config.AIConfig{
		Pricing: map[string]config.ModelPricing{
			"claude-opus-5-5": {InputUSDPerMillion: 4, OutputUSDPerMillion: 20, CachedInputUSDPerMillion: 0.2},
			"free-model":      {Free: true},
		},
	}
}

func newCostDB(t *testing.T) *database.DB {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "c.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestRecordModelCallStoresCostOnceWithRates(t *testing.T) {
	db := newCostDB(t)
	ai := costTestAI()
	u := &schema.TokenUsage{PromptTokens: 1_000_000, CompletionTokens: 100_000, TotalTokens: 1_100_000,
		PromptTokenDetails: schema.PromptTokenDetails{CachedTokens: 500_000}}
	info := ModelCallInfo{Model: "claude-opus-5-5", Provider: "claude", ChannelID: "anthropic"}
	if _, err := RecordModelCall(db, ai, "c1", 1, u, "", nil, info); err != nil {
		t.Fatal(err)
	}
	// (a) computed at call time with the right rates: 0.5M*4 + 0.5M*0.2 + 0.1M*20 = 2+0.1+2
	// (b) editing the pricing later does not change what is stored
	ai.Pricing["claude-opus-5-5"] = config.ModelPricing{InputUSDPerMillion: 99, OutputUSDPerMillion: 99}
	got := readCalls(t, db)[0]
	if got.source.String != "computed" || math.Abs(got.cost.Float64-4.1) > 1e-9 || got.rin.Float64 != 4 || got.rout.Float64 != 20 || got.rcached.Float64 != 0.2 {
		t.Fatalf("%+v", got)
	}
}

func TestRecordModelCallProviderWinsFreeVsUnpriced(t *testing.T) {
	db := newCostDB(t)
	ai := costTestAI()
	u := &schema.TokenUsage{PromptTokens: 1000, CompletionTokens: 1000, TotalTokens: 2000}
	pc := 0.0123
	RecordModelCall(db, ai, "c", 1, u, "", &pc, ModelCallInfo{Model: "claude-opus-5-5"})          // (c) provider wins
	RecordModelCall(db, ai, "c", 2, u, "", nil, ModelCallInfo{Model: "free-model"})               // (d) free
	RecordModelCall(db, ai, "c", 3, u, "", nil, ModelCallInfo{Model: "glm-5.3-flash-uncensored"}) // (d) unpriced
	got := readCalls(t, db)
	if got[0].source.String != "provider" || got[0].cost.Float64 != 0.0123 || got[0].rin.Float64 != 0 {
		t.Fatalf("provider: %+v", got[0])
	}
	if got[1].source.String != "free" || !got[1].cost.Valid || got[1].cost.Float64 != 0 {
		t.Fatalf("free: %+v", got[1])
	}
	if got[2].source.String != "unpriced" || got[2].cost.Valid {
		t.Fatalf("unpriced must be NULL: %+v", got[2])
	}
}

func TestUsageSinkRecordsNonDefaultChannel(t *testing.T) {
	db := newCostDB(t)
	ai := config.AIConfig{DefaultChannel: "def", Pricing: costTestAI().Pricing}
	old := ModelCallUsageSink
	defer func() { ModelCallUsageSink = old }()
	ModelCallUsageSink = func(conv string, idx int, usage *schema.TokenUsage, manifest string, cost *float64, info ModelCallInfo) {
		if _, err := RecordModelCall(db, ai, conv, idx, usage, manifest, cost, info); err != nil {
			t.Error(err)
		}
	}
	// A run resolved to a non-default channel (as the handler does per request) carries that channel's identity.
	acc := newEinoRunUsageAccumulator("conv")
	acc.info = ModelCallInfo{Model: "claude-opus-5-5", Provider: "claude", ChannelID: "anthropic"}
	acc.AddUsage(&schema.TokenUsage{PromptTokens: 1_000_000, CompletionTokens: 0, TotalTokens: 1_000_000})
	got := readCalls(t, db)[0]
	if got.model.String != "claude-opus-5-5" || got.provider.String != "claude" || got.channel.String != "anthropic" || math.Abs(got.cost.Float64-4) > 1e-9 {
		t.Fatalf("%+v", got)
	}
}
