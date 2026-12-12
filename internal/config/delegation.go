package config

import "strings"

// DelegationConfig controls selective delegation between AI participants (internal/delegation). The Environment
// owns every decision; the model only proposes. All numeric fields use "0 = built-in default".
type DelegationConfig struct {
	// Enabled switches delegation off entirely when false. nil = enabled.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Default is the approval policy for a delegation: ask (human approval through HITL), allow or deny.
	// A delegation to ANOTHER provider sends evidence and context to that provider, so the default is ask.
	Default string `yaml:"default,omitempty" json:"default,omitempty"`
	// SameProvider overrides Default for a delegation whose target uses the same provider as the requester
	// (ask|allow|deny). Empty = follow Default.
	SameProvider string `yaml:"same_provider,omitempty" json:"same_provider,omitempty"`
	// MaxPerTurn / MaxPerConversation bound how many delegations one turn / one conversation may start.
	MaxPerTurn         int `yaml:"max_per_turn,omitempty" json:"max_per_turn,omitempty"`
	MaxPerConversation int `yaml:"max_per_conversation,omitempty" json:"max_per_conversation,omitempty"`
	// BudgetTokens / BudgetUSD cap one delegation (USD 0 = no USD cap; tokens are always bounded).
	BudgetTokens int     `yaml:"budget_tokens,omitempty" json:"budget_tokens,omitempty"`
	BudgetUSD    float64 `yaml:"budget_usd,omitempty" json:"budget_usd,omitempty"`
	// TimeoutSeconds is the wall-clock limit of the delegate run; ApprovalTimeoutSeconds bounds the wait for a human.
	TimeoutSeconds         int `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
	ApprovalTimeoutSeconds int `yaml:"approval_timeout_seconds,omitempty" json:"approval_timeout_seconds,omitempty"`
	// MaxIterations bounds the delegate's ReAct iterations.
	MaxIterations int `yaml:"max_iterations,omitempty" json:"max_iterations,omitempty"`
}

const (
	DelegationPolicyAsk   = "ask"
	DelegationPolicyAllow = "allow"
	DelegationPolicyDeny  = "deny"
)

func (c DelegationConfig) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

func normalizeDelegationPolicy(v, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case DelegationPolicyAsk, DelegationPolicyAllow, DelegationPolicyDeny:
		return strings.ToLower(strings.TrimSpace(v))
	}
	return fallback
}

// Policy returns the approval policy for a delegation. An unknown or empty value never widens access: the
// general default falls back to ask.
func (c DelegationConfig) Policy(sameProvider bool) string {
	def := normalizeDelegationPolicy(c.Default, DelegationPolicyAsk)
	if sameProvider {
		return normalizeDelegationPolicy(c.SameProvider, def)
	}
	return def
}

func positiveOr(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

func (c DelegationConfig) PerTurn() int         { return positiveOr(c.MaxPerTurn, 2) }
func (c DelegationConfig) PerConversation() int { return positiveOr(c.MaxPerConversation, 6) }
func (c DelegationConfig) Tokens() int          { return positiveOr(c.BudgetTokens, 60000) }
func (c DelegationConfig) Timeout() int         { return positiveOr(c.TimeoutSeconds, 300) }
func (c DelegationConfig) ApprovalTimeout() int { return positiveOr(c.ApprovalTimeoutSeconds, 600) }
func (c DelegationConfig) Iterations() int      { return positiveOr(c.MaxIterations, 8) }
func (c DelegationConfig) USD() float64 {
	if c.BudgetUSD > 0 {
		return c.BudgetUSD
	}
	return 0
}
