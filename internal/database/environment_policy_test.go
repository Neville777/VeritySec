package database

import "testing"

func TestEnvironmentPolicyOwnsExecutionLimits(t *testing.T) {
	db := newEnvTestDB(t)
	owner, err := db.CreateRBACUser("policy-owner", "Policy Owner", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.CreateEnvironment(owner.ID, "policy env", "")
	if err != nil {
		t.Fatal(err)
	}
	defaults, err := db.GetEnvironmentPolicy(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if defaults.Version != 0 || defaults.RunTokenBudget != 0 || defaults.ApprovalMode != EnvironmentApprovalInherit || len(defaults.AllowedTools) != 0 {
		t.Fatalf("unexpected defaults: %+v", defaults)
	}
	policy := &EnvironmentPolicy{EnvironmentID: env.ID, RunTokenBudget: 50000, MaxConcurrentExecutions: 2, ApprovalMode: EnvironmentApprovalRequired, AllowedTools: []string{"nmap", " ffuf ", "nmap"}}
	updated, err := db.UpdateEnvironmentPolicy(policy, owner.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Version != 1 || updated.RunTokenBudget != 50000 || updated.ApprovalMode != EnvironmentApprovalRequired {
		t.Fatalf("policy not stored: %+v", updated)
	}
	if len(updated.AllowedTools) != 2 {
		t.Fatalf("allowlist not normalized: %+v", updated.AllowedTools)
	}
	if _, err := db.UpdateEnvironmentPolicy(policy, owner.ID, 0); err == nil {
		t.Fatal("stale version must conflict")
	}
	if db.EnvironmentRunTokenBudget(env.ID) != 50000 {
		t.Fatal("environment budget not resolved")
	}

	allowed := func(tool string) bool {
		ok, _ := db.EnvironmentToolAllowed(env.ID, tool)
		return ok
	}
	if !allowed("nmap") || !allowed("ffuf") || allowed("curl") {
		t.Fatalf("allowlist not enforced: nmap=%v ffuf=%v curl=%v", allowed("nmap"), allowed("ffuf"), allowed("curl"))
	}
	if !allowed("tool_search") || !allowed("environment_activity") || !allowed("investigation_status") {
		t.Fatal("metadata tools must remain usable under an allowlist")
	}
	if _, err := db.SetEnvironmentCapability(env.ID, "ffuf", EnvironmentCapabilityDisabled, EnvironmentCapabilityTrusted, "duplicate of nmap", owner.ID); err != nil {
		t.Fatal(err)
	}
	if allowed("ffuf") {
		t.Fatal("disabled capability must be rejected")
	}
	if _, err := db.SetEnvironmentCapability(env.ID, "nmap", EnvironmentCapabilityAvailable, EnvironmentCapabilityUntrusted, "unknown provenance", owner.ID); err != nil {
		t.Fatal(err)
	}
	if allowed("nmap") {
		t.Fatal("untrusted capability must be rejected")
	}
	events, err := db.ListEnvironmentAudit(env.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]bool{}
	for _, e := range events {
		types[e.EventType] = true
	}
	if !types["policy.updated"] || !types["capability.updated"] {
		t.Fatalf("governance audit missing events: %+v", types)
	}
}

func TestEnvironmentPolicyRejectsInvalidValues(t *testing.T) {
	db := newEnvTestDB(t)
	env, err := db.CreateEnvironment("", "invalid policy", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateEnvironmentPolicy(&EnvironmentPolicy{EnvironmentID: env.ID, ApprovalMode: "sometimes"}, "", -1); err == nil {
		t.Fatal("invalid approval mode must fail")
	}
	if _, err := db.SetEnvironmentCapability(env.ID, "nmap", "maybe", EnvironmentCapabilityTrusted, "", ""); err == nil {
		t.Fatal("invalid capability status must fail")
	}
	if _, err := db.SetEnvironmentCapability(env.ID, "nmap", EnvironmentCapabilityAvailable, "vibes", "", ""); err == nil {
		t.Fatal("invalid trust must fail")
	}
}
