package toolguard

import (
	"testing"
	"time"

	"veritysec/internal/scope"
)

func parseTestPolicyScope(t *testing.T, raw string) *scope.Scope {
	t.Helper()
	s, err := scope.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("failed to parse scope: %v", err)
	}
	return s
}

func TestScopePolicy_DefaultDenyNoRules(t *testing.T) {
	sp := NewScopePolicy(nil, nil, nil, nil)
	d := sp.Evaluate(&EvaluationContext{ToolName: "nmap"})
	if d.Allowed {
		t.Fatal("expected default deny when no rules match")
	}
	if d.Reason == "" {
		t.Fatal("expected a reason")
	}
}

func TestScopePolicy_DefaultRulesAllowInScope(t *testing.T) {
	sp := NewScopePolicy(DefaultPolicyRules(), nil, nil, nil)
	sc := parseTestPolicyScope(t, `{"included":["10.0.0.0/24"]}`)
	d := sp.Evaluate(&EvaluationContext{
		ToolName:     "nmap",
		Target:       "10.0.0.5",
		ToolCategory: "recon",
		Scope:        sc,
		Now:          time.Now(),
	})
	if !d.Allowed {
		t.Fatalf("expected allowed, got denied: %s", d.Reason)
	}
	if len(d.Constraints) == 0 {
		t.Fatal("expected constraints")
	}
}

func TestScopePolicy_DenyOutOfScope(t *testing.T) {
	sp := NewScopePolicy(DefaultPolicyRules(), nil, nil, nil)
	sc := parseTestPolicyScope(t, `{"included":["10.0.0.0/24"]}`)
	d := sp.Evaluate(&EvaluationContext{
		ToolName: "nmap",
		Target:   "192.168.1.1",
		Scope:    sc,
		Now:      time.Now(),
	})
	if d.Allowed {
		t.Fatal("expected denied for out-of-scope target")
	}
	if d.PolicyID != "deny-out-of-scope" {
		t.Fatalf("expected deny-out-of-scope rule, got %s", d.PolicyID)
	}
}

func TestScopePolicy_RequireApprovalHighRisk(t *testing.T) {
	sp := NewScopePolicy(DefaultPolicyRules(), nil, nil, nil)
	sc := parseTestPolicyScope(t, `{"included":["10.0.0.0/24"]}`)
	d := sp.Evaluate(&EvaluationContext{
		ToolName:  "sqlmap",
		Target:    "10.0.0.5",
		RiskLevel: "high",
		Scope:     sc,
		Now:       time.Now(),
	})
	if d.Allowed {
		t.Fatal("expected not allowed for high-risk tool")
	}
	if !d.RequiresApproval {
		t.Fatal("expected requires_approval")
	}
}

func TestScopePolicy_CustomDenyRule(t *testing.T) {
	rules := []PolicyRule{
		{
			ID:          "deny-rm",
			Name:        "Deny rm commands",
			Priority:    1,
			ToolPattern: "rm_*",
			Action:      "deny",
		},
		{
			ID:          "allow-all",
			Name:        "Allow everything else",
			Priority:    100,
			ToolPattern: "*",
			Action:      "allow",
		},
	}
	sp := NewScopePolicy(rules, nil, nil, nil)
	d := sp.Evaluate(&EvaluationContext{ToolName: "rm_file"})
	if d.Allowed {
		t.Fatal("expected denied for rm_file")
	}

	d = sp.Evaluate(&EvaluationContext{ToolName: "nmap"})
	if !d.Allowed {
		t.Fatal("expected allowed for nmap")
	}
}

func TestScopePolicy_PriorityOrdering(t *testing.T) {
	rules := []PolicyRule{
		{ID: "low-priority", Name: "Allow", Priority: 100, ToolPattern: "*", Action: "allow"},
		{ID: "high-priority", Name: "Deny", Priority: 1, ToolPattern: "*", Action: "deny"},
	}
	sp := NewScopePolicy(rules, nil, nil, nil)
	d := sp.Evaluate(&EvaluationContext{ToolName: "test"})
	if d.Allowed {
		t.Fatal("expected higher-priority deny to win")
	}
	if d.PolicyID != "high-priority" {
		t.Fatalf("expected high-priority rule, got %s", d.PolicyID)
	}
}

func TestScopePolicy_NilPolicyAllows(t *testing.T) {
	var sp *ScopePolicy
	d := sp.Evaluate(&EvaluationContext{ToolName: "test"})
	if !d.Allowed {
		t.Fatal("nil policy should allow")
	}
}

func TestScopePolicy_ConditionNotIn(t *testing.T) {
	rules := []PolicyRule{
		{
			ID:          "deny-non-recon",
			Name:        "Deny non-recon",
			Priority:    10,
			ToolPattern: "*",
			Action:      "deny",
			Conditions: []PolicyCondition{
				{Field: "tool_category", Operator: "not_in", Values: []string{"recon", "info"}},
			},
		},
		{
			ID:          "allow-all",
			Name:        "Allow rest",
			Priority:    100,
			ToolPattern: "*",
			Action:      "allow",
		},
	}
	sp := NewScopePolicy(rules, nil, nil, nil)

	d := sp.Evaluate(&EvaluationContext{ToolName: "test", ToolCategory: "exploit"})
	if d.Allowed {
		t.Fatal("expected denied for exploit category")
	}

	d = sp.Evaluate(&EvaluationContext{ToolName: "test", ToolCategory: "recon"})
	if !d.Allowed {
		t.Fatal("expected allowed for recon category")
	}
}

func TestPolicyConditionMatch_Matches(t *testing.T) {
	c := PolicyCondition{Field: "target", Operator: "matches", Values: []string{"10.0.*"}}
	ctx := &EvaluationContext{Target: "10.0.0.1"}
	if !policyConditionMatch(c, ctx, "") {
		t.Fatal("expected match")
	}
	ctx2 := &EvaluationContext{Target: "192.168.1.1"}
	if policyConditionMatch(c, ctx2, "") {
		t.Fatal("expected no match")
	}
}
