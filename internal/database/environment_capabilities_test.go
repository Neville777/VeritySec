package database

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCapabilityLifecycleDoesNotAuthorizeEarlyStages(t *testing.T) {
	db := newEnvTestDB(t)
	env, err := db.CreateEnvironment("", "lifecycle", "")
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason := db.EnvironmentToolAllowed(env.ID, "nmap"); !ok {
		t.Fatalf("unmanaged tool should be allowed: %s", reason)
	}
	cap, err := db.DiscoverEnvironmentCapability(env.ID, "nmap", "builtin", "builtin:nmap", "7.94", "sha256:aaa", []string{"libpcap"}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if cap.State != CapabilityStateDiscovered || cap.Version != 1 {
		t.Fatalf("discover = %+v", cap)
	}
	assertCapDeniedInState(t, db, env.ID, "nmap", CapabilityStateDiscovered)

	if _, err := db.InstallEnvironmentCapability(env.ID, "nmap", "sha256:aaa", "alice"); err != nil {
		t.Fatal(err)
	}
	assertCapDeniedInState(t, db, env.ID, "nmap", CapabilityStateInstalled)

	if _, err := db.BeginEnvironmentCapabilityValidation(env.ID, "nmap", "alice"); err != nil {
		t.Fatal(err)
	}
	assertCapDeniedInState(t, db, env.ID, "nmap", CapabilityStateValidating)

	cap, err = db.RecordEnvironmentCapabilityValidation(env.ID, "nmap", true, "banner matches", "validator")
	if err != nil {
		t.Fatal(err)
	}
	if cap.State != CapabilityStateUnverified || cap.ValidationResult != "passed" {
		t.Fatalf("validation = %+v", cap)
	}
	assertCapDeniedInState(t, db, env.ID, "nmap", CapabilityStateUnverified)

	if _, err := db.PromoteEnvironmentCapability(env.ID, "nmap", "promoter"); err != nil {
		t.Fatal(err)
	}
	assertCapDeniedInState(t, db, env.ID, "nmap", CapabilityStateVerified)

	if _, err := db.ApproveEnvironmentCapability(env.ID, "nmap", "approved for external scope", "approver"); err != nil {
		t.Fatal(err)
	}
	if ok, reason := db.EnvironmentToolAllowed(env.ID, "nmap"); !ok {
		t.Fatalf("approved capability should execute: %s", reason)
	}
	if _, err := db.ActivateEnvironmentCapability(env.ID, "nmap", "activator"); err != nil {
		t.Fatal(err)
	}
	cap, err = db.GetEnvironmentCapability(env.ID, "nmap")
	if err != nil {
		t.Fatal(err)
	}
	if cap.State != CapabilityStateActive || cap.Version != 7 {
		t.Fatalf("active = %+v, want revision 7", cap)
	}
	if ok, reason := db.EnvironmentToolAllowed(env.ID, "nmap"); !ok {
		t.Fatalf("active capability should execute: %s", reason)
	}
}

func TestCapabilityLifecycleInvalidTransitionsAndQuarantine(t *testing.T) {
	db := newEnvTestDB(t)
	env, _ := db.CreateEnvironment("", "invalid transitions", "")
	if _, err := db.DiscoverEnvironmentCapability(env.ID, "ffuf", "builtin", "", "", "sha256:ffuf", nil, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PromoteEnvironmentCapability(env.ID, "ffuf", "alice"); !errors.Is(err, ErrCapabilityTransition) {
		t.Fatalf("promote before validation = %v", err)
	}
	if _, err := db.ActivateEnvironmentCapability(env.ID, "ffuf", "alice"); !errors.Is(err, ErrCapabilityTransition) {
		t.Fatalf("activate before approval = %v", err)
	}
	if _, err := db.DiscoverEnvironmentCapability(env.ID, "ffuf", "builtin", "", "", "sha256:other", nil, "alice"); !errors.Is(err, ErrCapabilityTransition) {
		t.Fatalf("different manifest without replace = %v", err)
	}
	if _, err := db.InstallEnvironmentCapability(env.ID, "ffuf", "sha256:ffuf", "alice"); err != nil {
		t.Fatal(err)
	}
	cap, err := db.QuarantineEnvironmentCapability(env.ID, "ffuf", "unexpected output", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if cap.State != CapabilityStateQuarantined || cap.QuarantinedFrom != CapabilityStateInstalled {
		t.Fatalf("quarantine = %+v", cap)
	}
	cap, err = db.RestoreEnvironmentCapability(env.ID, "ffuf", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if cap.State != CapabilityStateInstalled {
		t.Fatalf("restore = %+v", cap)
	}
	cap, err = db.RevokeEnvironmentCapability(env.ID, "ffuf", "retired", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if cap.State != CapabilityStateRevoked {
		t.Fatalf("revoke = %+v", cap)
	}
	if _, err := db.RevokeEnvironmentCapability(env.ID, "ffuf", "again", "alice"); !errors.Is(err, ErrCapabilityTransition) {
		t.Fatalf("double revoke = %v", err)
	}
}

func TestCapabilityValidationFailureReturnsToInstalled(t *testing.T) {
	db := newEnvTestDB(t)
	env, _ := db.CreateEnvironment("", "validation failure", "")
	if _, err := db.DiscoverEnvironmentCapability(env.ID, "curl", "builtin", "", "", "sha256:curl", nil, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.InstallEnvironmentCapability(env.ID, "curl", "", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.BeginEnvironmentCapabilityValidation(env.ID, "curl", "alice"); err != nil {
		t.Fatal(err)
	}
	cap, err := db.RecordEnvironmentCapabilityValidation(env.ID, "curl", false, "binary signature missing", "validator")
	if err != nil {
		t.Fatal(err)
	}
	if cap.State != CapabilityStateInstalled || cap.ValidationResult != "failed" {
		t.Fatalf("failed validation = %+v", cap)
	}
	if _, err := db.RecordEnvironmentCapabilityValidation(env.ID, "curl", true, "stale", "validator"); !errors.Is(err, ErrCapabilityTransition) {
		t.Fatalf("outcome without an open validation = %v", err)
	}
}

func TestCapabilityReplaceStartsANewRevision(t *testing.T) {
	db := newEnvTestDB(t)
	env, _ := db.CreateEnvironment("", "replace", "")
	steps := []struct {
		name string
		fn   func() error
	}{
		{"discover", func() error {
			_, err := db.DiscoverEnvironmentCapability(env.ID, "nuclei", "go", "github.com/projectdiscovery/nuclei", "3.1.0", "sha256:v1", nil, "alice")
			return err
		}},
		{"install", func() error { _, err := db.InstallEnvironmentCapability(env.ID, "nuclei", "", "alice"); return err }},
		{"validate", func() error { _, err := db.BeginEnvironmentCapabilityValidation(env.ID, "nuclei", "alice"); return err }},
		{"pass", func() error {
			_, err := db.RecordEnvironmentCapabilityValidation(env.ID, "nuclei", true, "ok", "v")
			return err
		}},
		{"promote", func() error { _, err := db.PromoteEnvironmentCapability(env.ID, "nuclei", "alice"); return err }},
		{"approve", func() error { _, err := db.ApproveEnvironmentCapability(env.ID, "nuclei", "ok", "alice"); return err }},
		{"activate", func() error { _, err := db.ActivateEnvironmentCapability(env.ID, "nuclei", "alice"); return err }},
	}
	for _, step := range steps {
		if err := step.fn(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
	}
	before, _ := db.GetEnvironmentCapability(env.ID, "nuclei")
	replaced, err := db.ReplaceEnvironmentCapability(env.ID, "nuclei", "go", "github.com/projectdiscovery/nuclei", "3.2.0", "sha256:v2", nil, "upgrade", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if replaced.State != CapabilityStateDiscovered || replaced.ImplementationVersion != "3.2.0" {
		t.Fatalf("replacement = %+v", replaced)
	}
	if replaced.Version <= before.Version {
		t.Fatalf("replacement revision %d should exceed %d", replaced.Version, before.Version)
	}
	assertCapDeniedInState(t, db, env.ID, "nuclei", CapabilityStateDiscovered)

	history, err := db.CapabilityHistory(env.ID, "nuclei", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 9 {
		t.Fatalf("history entries = %d, want 9", len(history))
	}
	if history[len(history)-1].ImplementationVersion != "3.1.0" || history[len(history)-1].Revision != 1 {
		t.Fatalf("oldest history = %+v", history[len(history)-1])
	}
	states := map[string]bool{}
	for _, h := range history {
		states[h.State] = true
	}
	for _, want := range []string{CapabilityStateActive, CapabilityStateRevoked, CapabilityStateDiscovered} {
		if !states[want] {
			t.Fatalf("history missing %s: %+v", want, states)
		}
	}
}

func TestCapabilityDiscoverRequiresProvenanceAndIsIdempotent(t *testing.T) {
	db := newEnvTestDB(t)
	env, _ := db.CreateEnvironment("", "provenance", "")
	if _, err := db.DiscoverEnvironmentCapability(env.ID, "nmap", "", "", "", "", nil, ""); err == nil {
		t.Fatal("discovery without provenance should fail")
	}
	first, err := db.DiscoverEnvironmentCapability(env.ID, "nmap", "builtin", "", "", "sha256:x", nil, "alice")
	if err != nil {
		t.Fatal(err)
	}
	second, err := db.DiscoverEnvironmentCapability(env.ID, "nmap", "builtin", "", "", "sha256:x", nil, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if first.Version != second.Version {
		t.Fatalf("idempotent discovery bumped version: %d -> %d", first.Version, second.Version)
	}
}

func TestLegacyCapabilityRowsKeepTheirExecutionGrant(t *testing.T) {
	db := newEnvTestDB(t)
	env, _ := db.CreateEnvironment("", "legacy", "")
	now := formatSQLiteUTC(time.Now().UTC())
	if _, err := db.Exec(`INSERT INTO environment_capabilities (environment_id, tool_name, status, trust, note, updated_by, updated_at)
		VALUES (?, 'nmap', 'available', 'trusted', '', 'legacy', ?), (?, 'ffuf', 'disabled', 'trusted', '', 'legacy', ?)`,
		env.ID, now, env.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := db.backfillCapabilityLifecycleStates(); err != nil {
		t.Fatal(err)
	}
	if ok, reason := db.EnvironmentToolAllowed(env.ID, "nmap"); !ok {
		t.Fatalf("legacy available capability lost execution: %s", reason)
	}
	if ok, reason := db.EnvironmentToolAllowed(env.ID, "ffuf"); ok {
		t.Fatalf("legacy disabled capability should stay denied: %s", reason)
	}
}

func assertCapDeniedInState(t *testing.T, db *DB, environmentID, tool, state string) {
	t.Helper()
	ok, reason := db.EnvironmentToolAllowed(environmentID, tool)
	if ok {
		t.Fatalf("capability in state %s should not execute", state)
	}
	if !strings.Contains(reason, state) {
		t.Fatalf("denial reason %q should name the state %q", reason, state)
	}
}

func TestPublishFileFollowsWorkspaceFileToolPolicy(t *testing.T) {
	db := newEnvTestDB(t)
	env, err := db.CreateEnvironment("", "publish", "")
	if err != nil {
		t.Fatal(err)
	}
	check := func(allowed []string, tool string, want bool) {
		t.Helper()
		p, err := db.GetEnvironmentPolicy(env.ID)
		if err != nil {
			t.Fatal(err)
		}
		p.AllowedTools = allowed
		if p, err = db.UpdateEnvironmentPolicy(p, "alice", p.Version); err != nil {
			t.Fatal(err)
		}
		if ok, reason := db.EnvironmentToolAllowed(env.ID, tool); ok != want {
			t.Fatalf("allowlist %v tool %s: allowed=%v (%s), want %v", allowed, tool, ok, reason, want)
		}
	}
	check(nil, "publish_file", true)                            // no allowlist
	check([]string{"write_file", "nmap"}, "publish_file", true) // file tools allowed
	check([]string{"edit_file"}, "publish_file", true)          //
	check([]string{"nmap"}, "publish_file", false)              // explicit list without file tools
	check([]string{"read_file"}, "publish_file", false)         // read-only does not imply publishing
	check([]string{"write_file"}, "nmap", false)                // the rule does not widen other tools
	check([]string{"publish_file"}, "publish_file", true)       // listed explicitly
}
