package app

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"veritysec/internal/authctx"
	"veritysec/internal/database"
	"veritysec/internal/mcp"

	"go.uber.org/zap"
)

func TestApprovalIsBoundToEgressRevision(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "approval-egress.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	user, conversation := newToolUser(t, db, "approval-egress")
	env, err := db.CreateEnvironment(user.ID, "approval egress", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AttachConversationToEnvironment(conversation.ID, env.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	profile, err := db.UpsertEnvironmentEgress(&database.EnvironmentEgress{EnvironmentID: env.ID, Name: "lab", ProxyURL: "socks5://127.0.0.1:1080"}, user.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{EnvironmentID: env.ID, ApprovalMode: database.EnvironmentApprovalRequired}, "admin", -1); err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:read": true, "project:write": true})
	authorize := func(executionID string) error {
		ctx := authctx.WithPrincipal(mcp.WithMCPConversationID(t.Context(), conversation.ID), principal)
		ctx, ref := mcp.WithResolvedEnvironment(ctx)
		_ = ref
		ctx = mcp.WithMCPExecutionID(ctx, executionID)
		return authorizeEnvironmentToolUse(ctx, db, "nmap", map[string]interface{}{"target": "10.0.0.1"})
	}
	if err := authorize("exec-a"); err == nil || !strings.Contains(err.Error(), "approval required") {
		t.Fatalf("expected approval request, got %v", err)
	}
	pending, err := db.ListEnvironmentApprovals(env.ID, "pending", 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending: %+v %v", pending, err)
	}
	if pending[0].EgressVersion != profile.Version {
		t.Fatalf("approval not bound to egress revision: %+v", pending[0])
	}
	if err := db.ApproveForTest(pending[0].ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if err := authorize("exec-b"); err != nil {
		t.Fatalf("approved call should dispatch: %v", err)
	}
	if _, err := db.UpsertEnvironmentEgress(&database.EnvironmentEgress{EnvironmentID: env.ID, Name: "lab", ProxyURL: "socks5://127.0.0.1:2080"}, user.ID, profile.Version); err != nil {
		t.Fatal(err)
	}
	// A request for the new revision is approved...
	if err := authorize("exec-c"); err == nil || !strings.Contains(err.Error(), "egress revision") {
		t.Fatalf("changed egress revision should require a new approval, got %v", err)
	}
	// A frozen approval from revision 1 cannot authorize revision 2.
	pending, err = db.ListEnvironmentApprovals(env.ID, "pending", 10)
	if err != nil || len(pending) != 1 || pending[0].EgressVersion != profile.Version+1 {
		t.Fatalf("new revision pending: %+v %v", pending, err)
	}
}

func TestQuarantinedCapabilityBlocksDispatchAndInvalidatesApproval(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "approval-cap.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	user, conversation := newToolUser(t, db, "approval-cap")
	env, err := db.CreateEnvironment(user.ID, "approval capability", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AttachConversationToEnvironment(conversation.ID, env.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{EnvironmentID: env.ID, ApprovalMode: database.EnvironmentApprovalRequired}, "admin", -1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DiscoverEnvironmentCapability(env.ID, "ffuf", "builtin", "builtin:ffuf", "2.1", "sha256:ffuf", nil, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.InstallEnvironmentCapability(env.ID, "ffuf", "sha256:ffuf", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.BeginEnvironmentCapabilityValidation(env.ID, "ffuf", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordEnvironmentCapabilityValidation(env.ID, "ffuf", true, "ok", "validator"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PromoteEnvironmentCapability(env.ID, "ffuf", "promoter"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApproveEnvironmentCapability(env.ID, "ffuf", "ok", "approver"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ActivateEnvironmentCapability(env.ID, "ffuf", "activator"); err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:read": true, "project:write": true})
	authorize := func(executionID string) error {
		ctx := authctx.WithPrincipal(mcp.WithMCPConversationID(t.Context(), conversation.ID), principal)
		ctx = mcp.WithMCPExecutionID(ctx, executionID)
		return authorizeEnvironmentToolUse(ctx, db, "ffuf", map[string]interface{}{"url": "https://example.com"})
	}
	if err := authorize("exec-ffuf-a"); err == nil || !strings.Contains(err.Error(), "approval required") {
		t.Fatalf("expected approval request, got %v", err)
	}
	pending, err := db.ListEnvironmentApprovals(env.ID, "pending", 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending: %+v %v", pending, err)
	}
	if err := db.ApproveForTest(pending[0].ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.QuarantineEnvironmentCapability(env.ID, "ffuf", "unexpected behavior", "admin"); err != nil {
		t.Fatal(err)
	}
	approval, err := db.GetEnvironmentApproval(pending[0].ID)
	if err != nil || approval.Status != database.EnvironmentApprovalInvalid {
		t.Fatalf("quarantine left approval usable: %+v %v", approval, err)
	}
	if err := authorize("exec-ffuf-b"); err == nil || !strings.Contains(err.Error(), "quarantined") {
		t.Fatalf("quarantined capability dispatched: %v", err)
	}
	if _, err := db.RestoreEnvironmentCapability(env.ID, "ffuf", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := authorize("exec-ffuf-c"); err == nil || !strings.Contains(err.Error(), "approval required") {
		t.Fatalf("restored capability should need a fresh approval: %v", err)
	}
}

func TestUnreadableEgressProfileFailsClosed(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "egress-unreadable.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	user, conversation := newToolUser(t, db, "egress-unreadable")
	env, err := db.CreateEnvironment(user.ID, "unreadable egress", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AttachConversationToEnvironment(conversation.ID, env.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	db.SetSecretKey("app-secret")
	if _, err := db.Exec(`INSERT INTO environment_egress_profiles
		(environment_id, name, proxy_url, expected_ips, created_at, updated_at, version)
		VALUES (?,?,?, '[]', ?, ?, 1)`, env.ID, "lab", "enc:v1:not-really-ciphertext", time.Now().UTC(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"project:read": true})
	ctx := authctx.WithPrincipal(mcp.WithMCPConversationID(t.Context(), conversation.ID), principal)
	ctx, _ = mcp.WithResolvedEnvironment(ctx)
	ctx = mcp.WithMCPExecutionID(ctx, "exec-unreadable")
	if err := authorizeEnvironmentToolUse(ctx, db, "nmap", nil); err == nil || !strings.Contains(err.Error(), "could not be read") {
		t.Fatalf("unreadable profile dispatched anyway: %v", err)
	}
}
