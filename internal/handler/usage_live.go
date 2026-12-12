package handler

import (
	"net/http"
	"sort"
	"time"

	"veritysec/internal/config"
	"veritysec/internal/database"

	"github.com/gin-gonic/gin"
)

var usageServerStart = time.Now()

var liveUsageAIConfig func() config.AIConfig

// SetLiveUsageAIConfig supplies the (hot-reloadable) AI config used for pricing.
func (h *EngagementHandler) SetLiveUsageAIConfig(f func() config.AIConfig) { liveUsageAIConfig = f }

// liveModelOut is one provider/channel/model entry of a usage window. CostUSD sums the costs stored with each call
// (nil when no call of the entry has a known cost).
type liveModelOut struct {
	Model            string           `json:"model"`
	Provider         string           `json:"provider,omitempty"`
	ChannelID        string           `json:"channel_id,omitempty"`
	Calls            int64            `json:"calls"`
	PromptTokens     int64            `json:"prompt_tokens"`
	CompletionTokens int64            `json:"completion_tokens"`
	CachedTokens     int64            `json:"cached_tokens"`
	TotalTokens      int64            `json:"total_tokens"`
	PriceSet         bool             `json:"price_set"`
	UnpricedCalls    int64            `json:"unpriced_calls"`
	Estimated        bool             `json:"estimated,omitempty"`
	CostSources      map[string]int64 `json:"cost_sources"`
	Note             string           `json:"note,omitempty"`
	CostUSD          *float64         `json:"cost_usd"`
}

type liveWindowOut struct {
	TotalUSD       float64        `json:"total_usd"`
	TotalKSh       *float64       `json:"total_ksh"`
	Partial        bool           `json:"partial"`
	UnpricedModels []string       `json:"unpriced_models"`
	UnpricedCalls  int64          `json:"unpriced_calls"`
	Estimated      bool           `json:"estimated"`
	EstimatedUSD   float64        `json:"estimated_usd"`
	Calls          int64          `json:"calls"`
	Groups         []liveModelOut `json:"groups"`
}

// buildLiveWindow sums the per-call costs stored at record time. Only legacy rows (recorded before costs were
// stored) are priced here from the current pricing table, and they are flagged estimated. A call carries exactly one
// cost, so a provider-reported cost is never added to a computed one.
func buildLiveWindow(groups []database.CostGroup, ai config.AIConfig) liveWindowOut {
	w := liveWindowOut{UnpricedModels: []string{}, Groups: []liveModelOut{}}
	idx := map[string]int{}
	unpriced := map[string]bool{}
	for _, g := range groups {
		key := g.Provider + "\x00" + g.ChannelID + "\x00" + g.Model
		i, ok := idx[key]
		if !ok {
			i = len(w.Groups)
			idx[key] = i
			w.Groups = append(w.Groups, liveModelOut{Model: g.Model, Provider: g.Provider, ChannelID: g.ChannelID, CostSources: map[string]int64{}})
		}
		o := &w.Groups[i]
		o.Calls += g.Calls
		o.PromptTokens += g.PromptTokens
		o.CompletionTokens += g.CompletionTokens
		o.CachedTokens += g.CachedTokens
		o.TotalTokens += g.TotalTokens
		w.Calls += g.Calls
		o.CostSources[g.Source] += g.Calls
		add := func(v float64) {
			if o.CostUSD == nil {
				z := 0.0
				o.CostUSD = &z
			}
			*o.CostUSD += v
			w.TotalUSD += v
		}
		switch g.Source {
		case config.CostSourceUnpriced:
			o.UnpricedCalls += g.Calls
			unpriced[g.Model] = true
		case "legacy":
			p, _, found := ai.LookupPricing(g.Model)
			if !found || !p.Priced() {
				o.UnpricedCalls += g.Calls
				unpriced[g.Model] = true
				continue
			}
			o.Estimated, w.Estimated = true, true
			c := 0.0
			if !p.Free {
				uncached := g.PromptTokens - g.CachedTokens
				if uncached < 0 {
					uncached = 0
				}
				c = float64(uncached)*p.InputUSDPerMillion/1e6 + float64(g.CachedTokens)*p.EffectiveCachedInputPrice()/1e6 +
					float64(g.CompletionTokens)*p.OutputUSDPerMillion/1e6
			}
			w.EstimatedUSD += c
			add(c)
		default: // provider | computed | free: the stored cost
			add(g.CostUSD)
		}
	}
	for i := range w.Groups {
		o := &w.Groups[i]
		o.PriceSet = o.UnpricedCalls == 0
		if o.UnpricedCalls > 0 {
			o.Note = "no price set"
		}
		w.UnpricedCalls += o.UnpricedCalls
	}
	for m := range unpriced {
		w.UnpricedModels = append(w.UnpricedModels, m)
	}
	sort.Strings(w.UnpricedModels)
	w.Partial = w.UnpricedCalls > 0
	return w
}

// Get returns token totals, per-model cost (summed from per-call stored costs) and KSh conversion.
func (h *EngagementHandler) GetLiveUsage(c *gin.Context) {
	u, err := h.db.GetLiveUsage(usageServerStart)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	ai := config.AIConfig{}
	if liveUsageAIConfig != nil {
		ai = liveUsageAIConfig()
	}
	now := time.Now()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	rateSet := ai.KesPerUSD > 0
	window := func(since time.Time) (liveWindowOut, bool) {
		g, err := h.db.ModelCallCostGroups(since)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return liveWindowOut{}, false
		}
		w := buildLiveWindow(g, ai)
		if rateSet {
			v := w.TotalUSD * ai.KesPerUSD
			w.TotalKSh = &v
		}
		return w, true
	}
	wAll, ok1 := window(time.Time{})
	wStart, ok2 := window(usageServerStart)
	wToday, ok3 := window(midnight)
	if !ok1 || !ok2 || !ok3 {
		return
	}
	models, totalUSD, ksh := wAll.Groups, wAll.TotalUSD, wAll.TotalKSh
	newest := any(nil)
	if u.Newest != "" {
		newest = u.Newest
	}
	costSince, _ := h.db.SumModelCallCost(usageServerStart)
	costToday, _ := h.db.SumModelCallCost(midnight)
	var orSpent any
	var orChecked any
	if v, t, err := h.db.GetOpenRouterKeyUsage(); err == nil {
		if v != nil {
			orSpent = *v
		}
		if t != nil {
			orChecked = t.UTC().Format(time.RFC3339)
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"cost_usd_recorded":     gin.H{"since_start": costSince, "today": costToday},
		"openrouter_spent_usd":  orSpent,
		"openrouter_checked_at": orChecked,
		"server_started_at":     usageServerStart.UTC().Format(time.RFC3339),
		"since_start":           u.SinceStart,
		"today":                 u.Today,
		"calls_since_start":     u.CallsSinceStart,
		"calls_today":           u.CallsToday,
		"models":                models,
		"total_usd":             totalUSD,
		"total_usdt":            totalUSD,
		"kes_per_usd":           ai.KesPerUSD,
		"rate_set":              rateSet,
		"total_ksh":             ksh,
		"newest_usage_at":       newest,
		"partial":               wAll.Partial,
		"unpriced_models":       wAll.UnpricedModels,
		"estimated":             wAll.Estimated,
		"windows":               gin.H{"all": wAll, "since_start": wStart, "today": wToday},
	})
}
