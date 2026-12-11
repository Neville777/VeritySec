package app

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"veritysec/internal/authctx"
	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"
	"veritysec/internal/security"

	"go.uber.org/zap"
)

func installFakeEgressProbe(t *testing.T, fn security.EgressProbeRunnerFunc) {
	t.Helper()
	orig := security.EgressProbeRunner
	security.EgressProbeRunner = fn
	t.Cleanup(func() { security.EgressProbeRunner = orig })
}

func waitForVerifications(t *testing.T, db *database.DB, envID, executionID string) []*database.EgressVerification {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		got, err := db.ListEgressVerifications(envID, executionID, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) > 0 {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatal("verification was not recorded")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestEnvironmentEgressObserverPinsRevisionAuditsAndVerifies(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "observer.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	user, conversation := newToolUser(t, db, "egress-observer")
	env, err := db.CreateEnvironment(user.ID, "observer env", "")
	if err != nil {
		t.Fatal(err)
	}
	profile, err := db.UpsertEnvironmentEgress(&database.EnvironmentEgress{
		EnvironmentID: env.ID, Name: "lab", ProxyURL: "socks5://operator:secret@127.0.0.1:1080",
	}, user.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	installFakeEgressProbe(t, func(ctx context.Context, snapshot security.EgressProbeSnapshot) security.EgressProbeResult {
		if snapshot.ProfileVersion != profile.Version || snapshot.ProfileName != "lab" {
			t.Errorf("probe did not receive the pinned revision: %+v", snapshot)
		}
		if snapshot.Runtime != "docker" || snapshot.Image != "veritysec-tools:latest" {
			t.Errorf("probe did not run from the pinned boundary: %+v", snapshot)
		}
		return security.EgressProbeResult{Verified: true, Method: "docker-curl", ObservedIP: "203.0.113.5"}
	})

	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:read": true})
	ctx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), conversation.ID), principal)
	ctx, ref := mcp.WithResolvedEnvironment(ctx)
	*ref = mcp.ResolvedEnvironment{
		ID: env.ID, EgressProfile: "lab", EgressVersion: profile.Version,
		EgressProxy: "socks5://operator:secret@127.0.0.1:1080",
	}
	ctx = mcp.WithMCPExecutionID(ctx, "exec-egress-1")

	observer := environmentEgressObserver(db, zap.NewNop())
	if err := observer(ctx, "nmap", security.EgressBoundary{Runtime: "docker", Image: "veritysec-tools:latest", Network: "host"}, ref); err != nil {
		t.Fatalf("observer: %v", err)
	}
	pin, err := db.GetExecutionEgressPin("exec-egress-1")
	if err != nil || pin == nil {
		t.Fatalf("pin: %+v %v", pin, err)
	}
	if pin.EnvironmentID != env.ID || pin.ProfileVersion != profile.Version || pin.ProfileName != "lab" || pin.Runtime != "docker" || pin.ConversationID != conversation.ID {
		t.Fatalf("unexpected pin: %+v", pin)
	}
	var snapshot security.EgressProbeSnapshot
	if err := json.Unmarshal([]byte(pin.SnapshotJSON), &snapshot); err != nil || snapshot.Image != "veritysec-tools:latest" || snapshot.ProxyURL == "" {
		t.Fatalf("snapshot not pinned: %s (%v)", pin.SnapshotJSON, err)
	}

	// A later profile change must not move the pinned execution.
	if _, err := db.UpsertEnvironmentEgress(&database.EnvironmentEgress{EnvironmentID: env.ID, Name: "lab", ProxyURL: "socks5://127.0.0.1:1081"}, user.ID, profile.Version); err != nil {
		t.Fatal(err)
	}
	if again, _ := db.GetExecutionEgressPin("exec-egress-1"); again.ProfileVersion != profile.Version {
		t.Fatalf("pin moved after profile change: %+v", again)
	}

	verifications := waitForVerifications(t, db, env.ID, "exec-egress-1")
	if verifications[0].Status != database.EgressVerificationObserved || verifications[0].ObservedIP != "203.0.113.5" || verifications[0].Method != "docker-curl" {
		t.Fatalf("verification: %+v", verifications[0])
	}

	events, err := db.ListEnvironmentAudit(env.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	sawApplied, sawVerified := false, false
	for _, event := range events {
		switch event.EventType {
		case "egress.applied":
			sawApplied = true
			if !strings.Contains(event.DetailJSON, `"execution_id":"exec-egress-1"`) || strings.Contains(event.DetailJSON, "secret") {
				t.Errorf("applied audit: %s", event.DetailJSON)
			}
		case "egress.observed":
			sawVerified = true
			if !strings.Contains(event.DetailJSON, `"observed_ip":"203.0.113.5"`) || !strings.Contains(event.DetailJSON, `"execution_id":"exec-egress-1"`) {
				t.Errorf("observed audit: %s", event.DetailJSON)
			}
		}
	}
	if !sawApplied || !sawVerified {
		t.Fatalf("applied=%v verified=%v events=%+v", sawApplied, sawVerified, events)
	}
}

func TestEnvironmentEgressObserverRecordsFailedVerification(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "observer-fail.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	user, conversation := newToolUser(t, db, "egress-observer-fail")
	env, err := db.CreateEnvironment(user.ID, "observer fail env", "")
	if err != nil {
		t.Fatal(err)
	}
	installFakeEgressProbe(t, func(context.Context, security.EgressProbeSnapshot) security.EgressProbeResult {
		return security.EgressProbeResult{Method: "host-curl-proxy", Detail: "proxy connect tcp: connection refused"}
	})
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, nil)
	ctx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), conversation.ID), principal)
	ctx, ref := mcp.WithResolvedEnvironment(ctx)
	*ref = mcp.ResolvedEnvironment{ID: env.ID, EgressProfile: "lab", EgressVersion: 1, EgressProxy: "socks5://127.0.0.1:1080"}
	ctx = mcp.WithMCPExecutionID(ctx, "exec-egress-fail")

	if err := environmentEgressObserver(db, zap.NewNop())(ctx, "curl", security.EgressBoundary{Runtime: "host"}, ref); err != nil {
		t.Fatalf("observer: %v", err)
	}
	verifications := waitForVerifications(t, db, env.ID, "exec-egress-fail")
	if verifications[0].Status != database.EgressVerificationFailed || verifications[0].ObservedIP != "" {
		t.Fatalf("verification: %+v", verifications[0])
	}
	events, err := db.ListEnvironmentAudit(env.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	sawFailed := false
	for _, event := range events {
		if event.EventType == "egress.verification_failed" {
			sawFailed = true
		}
		if event.EventType == "egress.matched" || event.EventType == "egress.observed" {
			t.Fatalf("failed probe recorded as successful: %+v", event)
		}
	}
	if !sawFailed {
		t.Fatalf("failure was not audited: %+v", events)
	}
}

func TestEgressToolShowsExecutionsObservationsNotConfiguration(t *testing.T) {
	db, server, ctxFor := environmentToolServer(t)
	user, conversation := newToolUser(t, db, "egress-viewer")
	env, err := db.CreateEnvironment(user.ID, "egress view", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AttachConversationToEnvironment(conversation.ID, env.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertEnvironmentEgress(&database.EnvironmentEgress{EnvironmentID: env.ID, Name: "lab", ProxyURL: "socks5://user:secret@127.0.0.1:1080"}, user.ID, 0); err != nil {
		t.Fatal(err)
	}
	ctx := ctxFor(user, conversation, map[string]bool{"project:read": true, "project:write": true, "vulnerability:read": true}, database.RBACScopeAll)

	result, _, err := server.CallTool(ctx, builtin.ToolEnvironmentEgress, nil)
	if err != nil || result.IsError {
		t.Fatalf("egress tool: %v %s", err, toolText(result))
	}
	if !strings.Contains(toolText(result), "No execution has been verified") {
		t.Fatalf("unverified profile should not claim routing: %s", toolText(result))
	}

	if err := db.RecordEgressVerification(&database.EgressVerification{
		ExecutionID: "exec-view-1", EnvironmentID: env.ID, ProfileName: "lab", ProfileVersion: 1,
		Status: database.EgressVerificationVerified, Method: "docker-curl", ObservedIP: "198.51.100.20",
	}); err != nil {
		t.Fatal(err)
	}
	result, _, err = server.CallTool(ctx, builtin.ToolEnvironmentEgress, nil)
	if err != nil || result.IsError {
		t.Fatalf("egress tool: %v %s", err, toolText(result))
	}
	body := toolText(result)
	if !strings.Contains(body, "matched via docker-curl observed_ip=198.51.100.20") || !strings.Contains(body, "execution exec-view-1") {
		t.Fatalf("observation not shown: %s", body)
	}
	if strings.Contains(body, "secret") {
		t.Fatalf("proxy secret leaked: %s", body)
	}
}

func TestResumedExecutionUsesPinnedEgressRevision(t *testing.T) {
	db, _, ctxFor := environmentToolServer(t)
	user, conversation := newToolUser(t, db, "egress-recovery")
	env, err := db.CreateEnvironment(user.ID, "egress recovery", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AttachConversationToEnvironment(conversation.ID, env.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	first, err := db.UpsertEnvironmentEgress(&database.EnvironmentEgress{EnvironmentID: env.ID, Name: "lab", ProxyURL: "socks5://127.0.0.1:1080"}, user.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertEnvironmentEgress(&database.EnvironmentEgress{EnvironmentID: env.ID, Name: "lab", ProxyURL: "socks5://127.0.0.1:2080"}, user.ID, first.Version); err != nil {
		t.Fatal(err)
	}
	if err := db.PinExecutionEgress(database.ExecutionEgressPin{
		ExecutionID: "exec-resume", EnvironmentID: env.ID, ConversationID: conversation.ID, ToolName: "nmap",
		ProfileName: "lab", ProfileVersion: first.Version, Runtime: "host",
		SnapshotJSON: `{"profile_name":"lab","profile_version":1,"proxy_url":"socks5://127.0.0.1:1080","runtime":"host"}`,
	}); err != nil {
		t.Fatal(err)
	}

	ctx := ctxFor(user, conversation, map[string]bool{"project:read": true, "project:write": true}, database.RBACScopeAll)
	ctx, ref := mcp.WithResolvedEnvironment(ctx)
	ctx = mcp.WithMCPExecutionID(ctx, "exec-resume")
	if err := authorizeEnvironmentToolUse(ctx, db, "nmap", nil); err != nil {
		t.Fatalf("authorize: %v", err)
	}
	if ref.EgressVersion != first.Version || ref.EgressProxy != "socks5://127.0.0.1:1080" {
		t.Fatalf("resumed execution moved to the current profile: %+v", ref)
	}
	events, err := db.ListEnvironmentAudit(env.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	sawRecovered := false
	for _, event := range events {
		if event.EventType == "egress.recovered" && strings.Contains(event.DetailJSON, `"execution_id":"exec-resume"`) {
			sawRecovered = true
		}
	}
	if !sawRecovered {
		t.Fatalf("recovery was not audited: %+v", events)
	}
}

func TestEnvironmentEgressObserverComparesExpectedIdentity(t *testing.T) {
	cases := []struct {
		name       string
		expected   []string
		observed   string
		wantStatus string
		wantEvent  string
	}{
		{"no expectation is only observed", nil, "203.0.113.9", database.EgressVerificationObserved, "egress.observed"},
		{"exact match", []string{"203.0.113.9"}, "203.0.113.9", database.EgressVerificationMatched, "egress.matched"},
		{"cidr match", []string{"203.0.113.0/24"}, "203.0.113.9", database.EgressVerificationMatched, "egress.matched"},
		{"mismatch", []string{"203.0.113.10"}, "203.0.113.9", database.EgressVerificationMismatched, "egress.mismatched"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db, err := database.NewDB(filepath.Join(t.TempDir(), "expected.db"), zap.NewNop())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { db.Close() })
			user, conversation := newToolUser(t, db, "egress-expected")
			env, err := db.CreateEnvironment(user.ID, "expected identity", "")
			if err != nil {
				t.Fatal(err)
			}
			installFakeEgressProbe(t, func(context.Context, security.EgressProbeSnapshot) security.EgressProbeResult {
				return security.EgressProbeResult{Verified: true, Method: "docker-curl", ObservedIP: tc.observed}
			})
			principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, nil)
			ctx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), conversation.ID), principal)
			ctx, ref := mcp.WithResolvedEnvironment(ctx)
			*ref = mcp.ResolvedEnvironment{
				ID: env.ID, EgressProfile: "lab", EgressVersion: 1,
				EgressProxy: "socks5://127.0.0.1:1080", EgressExpectedIPs: tc.expected,
			}
			ctx = mcp.WithMCPExecutionID(ctx, "exec-expected")
			if err := environmentEgressObserver(db, zap.NewNop())(ctx, "curl", security.EgressBoundary{Runtime: "docker", Image: "img", Network: "host"}, ref); err != nil {
				t.Fatalf("observer: %v", err)
			}
			got := waitForVerifications(t, db, env.ID, "exec-expected")
			if got[0].Status != tc.wantStatus {
				t.Fatalf("status = %q want %q", got[0].Status, tc.wantStatus)
			}
			events, err := db.ListEnvironmentAudit(env.ID, 20)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, event := range events {
				if event.EventType == tc.wantEvent {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing %s in %+v", tc.wantEvent, events)
			}
		})
	}
}
