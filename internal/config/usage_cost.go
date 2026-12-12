package config

import "strings"

// Cost sources stored with every model call.
const (
	CostSourceProvider = "provider" // the provider reported the USD cost
	CostSourceComputed = "computed" // tokens x the price in effect when the call happened
	CostSourceFree     = "free"     // deliberate free-plan marker: exactly $0
	CostSourceUnpriced = "unpriced" // no price known: cost is unknown (NULL), never a fake 0
)

// CallCost is the cost of one model call, decided once when the call happens.
type CallCost struct {
	USD        *float64 // nil only for unpriced
	Source     string
	InputRate  float64 // USD per million tokens used (snapshot; 0 for provider/free/unpriced)
	OutputRate float64
	CachedRate float64
}

// CostForCall prices one call. A provider-reported cost always wins and nothing is added to it.
// Otherwise the pricing table (source of truth at call time) is used: free entries cost 0 on purpose,
// priced entries are computed from tokens, and anything else is unpriced.
func (c AIConfig) CostForCall(model string, prompt, completion, cached int, providerUSD *float64) CallCost {
	if providerUSD != nil {
		v := *providerUSD
		return CallCost{USD: &v, Source: CostSourceProvider}
	}
	p, _, ok := c.LookupPricing(strings.TrimSpace(model))
	if !ok || !p.Priced() {
		return CallCost{Source: CostSourceUnpriced}
	}
	if p.Free {
		z := 0.0
		return CallCost{USD: &z, Source: CostSourceFree}
	}
	if p.InputUSDPerMillion == 0 && p.OutputUSDPerMillion == 0 && p.CachedInputUSDPerMillion == 0 {
		z := 0.0 // zero prices with a note: deliberate free
		return CallCost{USD: &z, Source: CostSourceFree}
	}
	if cached < 0 {
		cached = 0
	}
	uncached := prompt - cached
	if uncached < 0 {
		uncached = 0
	}
	cr := p.EffectiveCachedInputPrice()
	v := float64(uncached)*p.InputUSDPerMillion/1e6 + float64(cached)*cr/1e6 + float64(completion)*p.OutputUSDPerMillion/1e6
	return CallCost{USD: &v, Source: CostSourceComputed, InputRate: p.InputUSDPerMillion, OutputRate: p.OutputUSDPerMillion, CachedRate: cr}
}
