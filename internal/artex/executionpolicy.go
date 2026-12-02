package artex

import (
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"veritysec/internal/scope"

	"go.uber.org/zap"
)

// PolicyDecision is the outcome of a policy evaluation.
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

// ExecutionPolicy evaluates whether a requested operation is authorized.
type ExecutionPolicy struct {
	mu       sync.RWMutex
	defaults []PolicyRule
	storage  PolicyStorage
	audit    *AuditLog
	logger   *zap.Logger
}

// NewExecutionPolicy creates a policy engine with default rules and optional
// persistent storage. If audit is non-nil, every evaluation is logged.
func NewExecutionPolicy(defaults []PolicyRule, storage PolicyStorage, audit *AuditLog, logger *zap.Logger) *ExecutionPolicy {
	if logger == nil {
		logger = zap.NewNop()
	}
	sorted := make([]PolicyRule, len(defaults))
	copy(sorted, defaults)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Priority < sorted[j].Priority })
	return &ExecutionPolicy{
		defaults: sorted,
		storage:  storage,
		audit:    audit,
		logger:   logger,
	}
}

// DefaultRules returns a baseline rule set that denies nothing but requires
// approval for high-risk categories and enforces scope checks on network tools.
func DefaultRules() []PolicyRule {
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
			ID:       "default-allow",
			Name:     "Default allow with scope enforcement",
			Priority: 1000,
			ToolPattern: "*",
			Action:   "allow",
			Constraints: map[string]string{"network": "target-only"},
		},
	}
}

// Evaluate checks whether the operation described by ctx is authorized.
// Rules are evaluated in priority order; the first matching rule wins.
func (ep *ExecutionPolicy) Evaluate(ctx *EvaluationContext) *PolicyDecision {
	if ep == nil {
		return &PolicyDecision{Allowed: true, Reason: "no policy engine configured"}
	}

	rules := ep.effectiveRules(ctx.EngagementID)

	// Pre-compute scope decision if a scope is available and a target is given.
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
		if !toolPatternMatch(rule.ToolPattern, ctx.ToolName) {
			continue
		}
		if !conditionsMatch(rule.Conditions, ctx, scopeResult) {
			continue
		}

		pd := applyAction(rule)
		ep.logger.Debug("policy evaluation",
			zap.String("rule_id", rule.ID),
			zap.String("tool", ctx.ToolName),
			zap.Bool("allowed", pd.Allowed),
		)

		if ep.audit != nil {
			ep.audit.RecordPolicyDecision(pd, ctx.ToolName, "", ctx.EngagementID, ctx.Target)
		}
		return pd
	}

	// No rule matched — deny by default (closed policy).
	pd := &PolicyDecision{Allowed: false, Reason: "no matching policy rule (default deny)"}
	if ep.audit != nil {
		ep.audit.RecordPolicyDecision(pd, ctx.ToolName, "", ctx.EngagementID, ctx.Target)
	}
	return pd
}

// SetDefaults atomically replaces the default rules.
func (ep *ExecutionPolicy) SetDefaults(rules []PolicyRule) {
	sorted := make([]PolicyRule, len(rules))
	copy(sorted, rules)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Priority < sorted[j].Priority })
	ep.mu.Lock()
	ep.defaults = sorted
	ep.mu.Unlock()
}

func (ep *ExecutionPolicy) effectiveRules(engagementID string) []PolicyRule {
	ep.mu.RLock()
	defaults := ep.defaults
	ep.mu.RUnlock()

	if ep.storage != nil && engagementID != "" {
		if extra, err := ep.storage.LoadPolicyRules(engagementID); err == nil && len(extra) > 0 {
			merged := make([]PolicyRule, 0, len(defaults)+len(extra))
			merged = append(merged, defaults...)
			merged = append(merged, extra...)
			sort.Slice(merged, func(i, j int) bool { return merged[i].Priority < merged[j].Priority })
			return merged
		}
	}
	return defaults
}

func applyAction(r PolicyRule) *PolicyDecision {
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

func toolPatternMatch(pattern, name string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	matched, _ := filepath.Match(pattern, name)
	return matched
}

func conditionsMatch(conditions []PolicyCondition, ctx *EvaluationContext, scopeResult string) bool {
	for _, c := range conditions {
		if !conditionMatch(c, ctx, scopeResult) {
			return false
		}
	}
	return true
}

func conditionMatch(c PolicyCondition, ctx *EvaluationContext, scopeResult string) bool {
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
