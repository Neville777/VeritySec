package handler

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudwego/eino/schema"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"veritysec/internal/config"
	"veritysec/internal/database"
)

func TestLiveUsageSumsStoredCosts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := database.NewDB(filepath.Join(t.TempDir(), "u.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	f := func(v float64) *float64 { return &v }
	rec := func(idx int, u *schema.TokenUsage, r database.ModelCallRecord) {
		if err := db.RecordModelCallUsageFull("conv", idx, u, "", r); err != nil {
			t.Fatal(err)
		}
	}
	tok := func(p, c, cached int) *schema.TokenUsage {
		return &schema.TokenUsage{PromptTokens: p, CompletionTokens: c, TotalTokens: p + c, PromptTokenDetails: schema.PromptTokenDetails{CachedTokens: cached}}
	}
	// Anthropic: computed at call time (2 calls), 1M prompt (500k cached) + 100k completion = $4.10 each
	for i := 1; i <= 2; i++ {
		rec(i, tok(1_000_000, 100_000, 500_000), database.ModelCallRecord{Model: "claude-opus-5-5", Provider: "claude", ChannelID: "anthropic",
			CostUSD: f(4.1), CostSource: "computed", InputRate: 4, OutputRate: 20, CachedRate: 0.2})
	}
	// OpenRouter: provider-reported cost, stored once, never added to anything computed
	rec(3, tok(1000, 1000, 0), database.ModelCallRecord{Model: "or/model", Provider: "openai", ChannelID: "or", CostUSD: f(0.25), CostSource: "provider"})
	// Free plan: deliberate zero
	rec(4, tok(5000, 5000, 0), database.ModelCallRecord{Model: "DeepSeek V4.1 Flash", Provider: "openai", ChannelID: "free", CostUSD: f(0), CostSource: "free"})
	// Unpriced: unknown, excluded from total
	rec(5, tok(7000, 7000, 0), database.ModelCallRecord{Model: "glm-5.3-flash-uncensored", Provider: "openai", ChannelID: "silk", CostSource: "unpriced"})
	// Legacy row (no cost source / model): estimated from the CURRENT pricing, flagged estimated
	if _, err := db.Exec(`INSERT INTO model_call_usage (conversation_id, call_index, prompt_tokens, completion_tokens, cached_tokens, total_tokens, created_at) VALUES ('old', 1, 1000000, 0, 0, 1000000, ?)`, time.Now()); err != nil {
		t.Fatal(err)
	}

	h := &EngagementHandler{db: db}
	liveUsageAIConfig = func() config.AIConfig {
		return config.AIConfig{KesPerUSD: 129, Pricing: map[string]config.ModelPricing{
			// current prices differ from stored ones on purpose: stored costs must not change
			"claude-opus-5-5": {InputUSDPerMillion: 100, OutputUSDPerMillion: 100},
		}}
	}
	defer func() { liveUsageAIConfig = nil }()
	r := gin.New()
	r.GET("/u", h.GetLiveUsage)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/u", nil))
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	var out struct {
		TotalUSD       float64  `json:"total_usd"`
		TotalKSh       float64  `json:"total_ksh"`
		Partial        bool     `json:"partial"`
		UnpricedModels []string `json:"unpriced_models"`
		Models         []struct {
			Model    string   `json:"model"`
			Channel  string   `json:"channel_id"`
			PriceSet bool     `json:"price_set"`
			CostUSD  *float64 `json:"cost_usd"`
		} `json:"models"`
		Windows map[string]struct {
			TotalUSD float64 `json:"total_usd"`
			Partial  bool    `json:"partial"`
		} `json:"windows"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	// 8.2 (computed) + 0.25 (provider) + 0 (free) + legacy unknown model (unpriced under current table)
	want := 8.2 + 0.25
	if math.Abs(out.TotalUSD-want) > 1e-9 || math.Abs(out.TotalKSh-want*129) > 1e-6 {
		t.Fatalf("total %v ksh %v", out.TotalUSD, out.TotalKSh)
	}
	if !out.Partial || len(out.UnpricedModels) != 2 {
		t.Fatalf("partial=%v unpriced=%v", out.Partial, out.UnpricedModels)
	}
	by := map[string]*float64{}
	priced := map[string]bool{}
	for _, m := range out.Models {
		by[m.Model] = m.CostUSD
		priced[m.Model] = m.PriceSet
	}
	if by["claude-opus-5-5"] == nil || math.Abs(*by["claude-opus-5-5"]-8.2) > 1e-9 {
		t.Fatalf("opus %v", by["claude-opus-5-5"])
	}
	if by["DeepSeek V4.1 Flash"] == nil || *by["DeepSeek V4.1 Flash"] != 0 || !priced["DeepSeek V4.1 Flash"] {
		t.Fatal("free must be deliberate $0 and priced")
	}
	if by["glm-5.3-flash-uncensored"] != nil || priced["glm-5.3-flash-uncensored"] {
		t.Fatal("unpriced must have null cost and price_set=false")
	}
	if !out.Windows["all"].Partial || !out.Windows["today"].Partial || math.Abs(out.Windows["since_start"].TotalUSD-want) > 1e-9 {
		t.Fatalf("windows %+v", out.Windows)
	}
}
