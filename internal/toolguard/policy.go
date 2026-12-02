package toolguard

import (
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"veritysec/internal/scope"

	"go.uber.org/zap"
)

// PolicyDecision is the outcome of a scope-based policy evaluation.
type PolicyDecision struct {
	Allowed          bool     `json:"allowed"`
	Reason           string   `json:"reason"`
	RequiresApproval bool     `json:"requires_approval,omitempty"`
	PolicyID         string   `json:"policy_id,omitempty"`
	Constraints      []string `json:"constraints,omitempty"`
}

// PolicyRule defines a single authorization rule.
type PolicyRule struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Priority    int               `json:"priority"`
	ToolPattern string            `json:"tool_pattern"`
	Action      string            `json:"action"` // "allow", "deny", "require_approval"
	Constraints map[string]string `json:"constraints,omitempty"`
	Conditions  []PolicyCondition `json:"conditions,omitempty"`
}

// PolicyCondition is a predicate on the execution context.
type PolicyCondition struct {
	Field    string   `json:"field"`    // "scope", "risk_level", "target", "tool_category"
	Operator string   `json:"operator"` // "in", "not_in", "matches", "equals"
	Values   []string `json:"values"`
}

// EvaluationContext carries the runtime state against which conditions are checked.
type EvaluationContext struct {
	ToolName     string
	Target       string
	RiskLevel    string
	ToolCategory string
	EngagementID string
	Scope        *scope.Scope
	Now          time.Time
}

// PolicyStorage loads rules from a persistent store.
type PolicyStorage interface {
	LoadPolicyRules(engagementID string) ([]PolicyRule, error)
}

// PolicyAuditFunc records policy evaluation events.
type PolicyAuditFunc func(decision *PolicyDecision, toolName, executionID, engagementID, target string)

// ScopePolicy evaluates whether a requested operation is authorized based on
// engagement scope and configurable rules. It complements the existing regex-based
// toolguard Policy with scope-aware authorization.
type ScopePolicy struct {
	mu       sync.RWMutex
	defaults []PolicyRule
	storage  PolicyStorage
	auditFn  PolicyAuditFunc
	logger   *zap.Logger
}

// NewScopePolicy creates a scope policy engine with default rules and optional
// persistent storage.
func NewScopePolicy(defaults []PolicyRule, storage PolicyStorage, auditFn PolicyAuditFunc, logger *zap.Logger) *ScopePolicy {
	if logger == nil {
		logger = zap.NewNop()
	}
	sorted := make([]PolicyRule, len(defaults))
	copy(sorted, defaults)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Priority < sorted[j].Priority })
	return &ScopePolicy{
		defaults: sorted,
		storage:  storage,
		auditFn:  auditFn,
		logger:   logger,
	}
}

// DefaultPolicyRules returns a baseline rule set that denies out-of-scope targets,
// requires approval for high-risk tools, and allows recon with constraints.
func DefaultPolicyRules() []PolicyRule {
	return []PolicyRule{
		{
			ID:          "deny-out-of-scope",
			Name:        "Deny out-of-scope targets",
			Priority:    10,
			ToolPattern: "*",
			Action:      "deny",
			Conditions: []PolicyCondition{
				{Field: "scope", Operator: "equals", Values: []string{"out_of_scope"}},
			},
		},
		{
			ID:          "approve-destructive",
			Name:        "Require approval for destructive tools",
			Priority:    20,
			ToolPattern: "*",
			Action:      "require_approval",
			Conditions: []PolicyCondition{
				{Field: "risk_level", Operator: "in", Values: []string{"high", "critical"}},
			},
		},
		{
			ID:          "allow-recon",
			Name:        "Allow reconnaissance tools",
			Priority:    100,
			ToolPattern: "*",
			Action:      "allow",
			Conditions: []PolicyCondition{
				{Field: "tool_category", Operator: "in", Values: []string{"recon", "passive", "info"}},
			},
			Constraints: map[string]string{"network": "target-only", "timeout": "60s"},
		},
		{
			ID:          "default-allow",
			Name:        "Default allow with scope enforcement",
			Priority:    1000,
			ToolPattern: "*",
			Action:      "allow",
			Constraints: map[string]string{"network": "target-only"},
		},
	}
}

// Evaluate checks whether the operation described by ctx is authorized.
// Rules are evaluated in priority order; the first matching rule wins.
func (sp *ScopePolicy) Evaluate(ctx *EvaluationContext) *PolicyDecision {
	if sp == nil {
		return &PolicyDecision{Allowed: true, Reason: "no policy engine configured"}
	}

	rules := sp.effectiveRules(ctx.EngagementID)

	var scopeResult string
	if ctx.Scope != nil && ctx.Target != "" {
		now := ctx.Now
		if now.IsZero() {
			now = time.Now()
		}
		d := scope.Evaluate(ctx.Scope, ctx.Target, now)
		switch d.Result {
		case scope.InScope:
			scopeResult = "in_scope"
		case scope.OutOfScope:
			scopeResult = "out_of_scope"
		case scope.RequiresApproval:
			scopeResult = "requires_approval"
		default:
			scopeResult = "unknown"
		}
	}

	for _, rule := range rules {
		if !policyToolPatternMatch(rule.ToolPattern, ctx.ToolName) {
			continue
		}
		if !policyConditionsMatch(rule.Conditions, ctx, scopeResult) {
			continue
		}

		pd := policyApplyAction(rule)
		sp.logger.Debug("policy evaluation",
			zap.String("rule_id", rule.ID),
			zap.String("tool", ctx.ToolName),
			zap.Bool("allowed", pd.Allowed),
		)

		if sp.auditFn != nil {
			sp.auditFn(pd, ctx.ToolName, "", ctx.EngagementID, ctx.Target)
		}
		return pd
	}

	pd := &PolicyDecision{Allowed: false, Reason: "no matching policy rule (default deny)"}
	if sp.auditFn != nil {
		sp.auditFn(pd, ctx.ToolName, "", ctx.EngagementID, ctx.Target)
	}
	return pd
}

// SetDefaults atomically replaces the default rules.
func (sp *ScopePolicy) SetDefaults(rules []PolicyRule) {
	sorted := make([]PolicyRule, len(rules))
	copy(sorted, rules)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Priority < sorted[j].Priority })
	sp.mu.Lock()
	sp.defaults = sorted
	sp.mu.Unlock()
}

func (sp *ScopePolicy) effectiveRules(engagementID string) []PolicyRule {
	sp.mu.RLock()
	defaults := sp.defaults
	sp.mu.RUnlock()

	if sp.storage != nil && engagementID != "" {
		if extra, err := sp.storage.LoadPolicyRules(engagementID); err == nil && len(extra) > 0 {
			merged := make([]PolicyRule, 0, len(defaults)+len(extra))
			merged = append(merged, defaults...)
			merged = append(merged, extra...)
			sort.Slice(merged, func(i, j int) bool { return merged[i].Priority < merged[j].Priority })
			return merged
		}
	}
	return defaults
}

func policyApplyAction(r PolicyRule) *PolicyDecision {
	pd := &PolicyDecision{PolicyID: r.ID}
	switch r.Action {
	case "allow":
		pd.Allowed = true
		pd.Reason = "allowed by rule: " + r.Name
	case "deny":
		pd.Allowed = false
		pd.Reason = "denied by rule: " + r.Name
	case "require_approval":
		pd.Allowed = false
		pd.RequiresApproval = true
		pd.Reason = "requires approval per rule: " + r.Name
	default:
		pd.Allowed = false
		pd.Reason = "unknown action in rule: " + r.Name
	}
	if len(r.Constraints) > 0 {
		for k, v := range r.Constraints {
			pd.Constraints = append(pd.Constraints, k+":"+v)
		}
		sort.Strings(pd.Constraints)
	}
	return pd
}

func policyToolPatternMatch(pattern, name string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	matched, _ := filepath.Match(pattern, name)
	return matched
}

func policyConditionsMatch(conditions []PolicyCondition, ctx *EvaluationContext, scopeResult string) bool {
	for _, c := range conditions {
		if !policyConditionMatch(c, ctx, scopeResult) {
			return false
		}
	}
	return true
}

func policyConditionMatch(c PolicyCondition, ctx *EvaluationContext, scopeResult string) bool {
	var actual string
	switch c.Field {
	case "scope":
		actual = scopeResult
	case "risk_level":
		actual = ctx.RiskLevel
	case "target":
		actual = ctx.Target
	case "tool_category":
		actual = ctx.ToolCategory
	default:
		return false
	}
	lower := strings.ToLower(actual)

	switch c.Operator {
	case "equals":
		for _, v := range c.Values {
			if strings.ToLower(v) == lower {
				return true
			}
		}
		return false
	case "in":
		for _, v := range c.Values {
			if strings.ToLower(v) == lower {
				return true
			}
		}
		return false
	case "not_in":
		for _, v := range c.Values {
			if strings.ToLower(v) == lower {
				return false
			}
		}
		return true
	case "matches":
		for _, v := range c.Values {
			if matched, _ := filepath.Match(strings.ToLower(v), lower); matched {
				return true
			}
		}
		return false
	default:
		return false
	}
}
