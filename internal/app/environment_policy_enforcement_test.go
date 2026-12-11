package app

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"veritysec/internal/authctx"
	"veritysec/internal/database"
	"veritysec/internal/mcp"

	"go.uber.org/zap"
)

func TestToolAuthorizerEnforcesEnvironmentCapabilitiesAndAllowlist(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "env-policy.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("env-policy-user", "Env Policy User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("policy chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{
		"agent:local-execute": true,
		"project:read":        true,
		"project:write":       true,
	})
	ctx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), conv.ID), principal)
	authorizer := mcpToolAuthorizer(db)

	if err := authorizer(ctx, "nmap", nil); err != nil {
		t.Fatalf("unrestricted environment should allow nmap: %v", err)
	}
	if _, err := db.SetEnvironmentCapability(env.ID, "nmap", database.EnvironmentCapabilityDisabled, database.EnvironmentCapabilityTrusted, "", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(ctx, "nmap", nil); err == nil {
		t.Fatal("disabled capability must be rejected at dispatch")
	}
	if err := authorizer(ctx, "tool_search", nil); err != nil {
		t.Fatalf("metadata tool must stay usable: %v", err)
	}
	if _, err := db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{
		EnvironmentID: env.ID, ApprovalMode: database.EnvironmentApprovalAuto, AllowedTools: []string{"ffuf"},
	}, user.ID, -1); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(ctx, "ffuf", nil); err != nil {
		t.Fatalf("allowlisted tool should run: %v", err)
	}
	if err := authorizer(ctx, "nmap", nil); err == nil {
		t.Fatal("tool outside the allowlist must be rejected")
	}
	if err := authorizer(ctx, "environment_activity", nil); err != nil {
		t.Fatalf("environment metadata tool should run: %v", err)
	}
}

func TestEnvironmentApprovalModeHoldsAndConsumesExactCalls(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "env-approval.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("env-approval-user", "Env Approval User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("approval chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{
		"agent:local-execute": true,
	})
	ctx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), conv.ID), principal)
	authorizer := mcpToolAuthorizer(db)

	if _, err := db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{
		EnvironmentID: env.ID, ApprovalMode: database.EnvironmentApprovalRequired,
	}, user.ID, -1); err != nil {
		t.Fatal(err)
	}

	args := map[string]interface{}{"target": "10.0.0.5"}
	if err := authorizer(ctx, "nmap", args); err == nil {
		t.Fatal("required approval must hold the first call")
	}
	if err := authorizer(ctx, "tool_search", nil); err != nil {
		t.Fatalf("metadata tools must not be held: %v", err)
	}
	approvals, err := db.ListEnvironmentApprovals(env.ID, database.EnvironmentApprovalPending, 10)
	if err != nil || len(approvals) != 1 || approvals[0].ToolName != "nmap" {
		t.Fatalf("pending approvals = %+v err=%v", approvals, err)
	}
	if _, err := db.DecideEnvironmentApproval(approvals[0].ID, true, user.ID, "looks scoped", time.Now().UTC(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(ctx, "nmap", args); err != nil {
		t.Fatalf("approved call must run: %v", err)
	}
	if err := authorizer(ctx, "nmap", args); err == nil {
		t.Fatal("a consumed approval must not authorize a second call")
	}
	// Different arguments are a different call.
	if err := authorizer(ctx, "nmap", map[string]interface{}{"target": "10.0.0.6"}); err == nil {
		t.Fatal("changed arguments need their own approval")
	}
}

func TestEnvironmentConcurrencyLimitRefusesExcessRuns(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "env-concurrency.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("env-concurrency-user", "Env Concurrency User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("concurrency chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{
		"agent:local-execute": true,
	})
	ctx := authctx.WithPrincipal(mcp.WithMCPExecutionID(mcp.WithMCPConversationID(context.Background(), conv.ID), "exec-new-run"), principal)
	authorizer := mcpToolAuthorizer(db)

	if _, err := db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{
		EnvironmentID: env.ID, ApprovalMode: database.EnvironmentApprovalAuto, MaxConcurrentExecutions: 1,
	}, user.ID, -1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO tool_executions (id, environment_id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES (?,?,?,?,?,?,?,?)`,
		"exec-running-1", env.ID, "nmap", "{}", "running", time.Now().UTC(), conv.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(ctx, "ffuf", nil); err == nil {
		t.Fatal("concurrency limit should refuse a new run")
	}
	if _, err := db.Exec(`UPDATE tool_executions SET status='completed' WHERE id='exec-running-1'`); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(ctx, "ffuf", nil); err != nil {
		t.Fatalf("limit should release after a run finishes: %v", err)
	}
}

func TestApprovalRevalidatesAccessAndCapabilityAfterDecision(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "env-revalidate.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	admin, err := db.CreateRBACUser("env-admin", "Env Admin", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	operator, err := db.CreateRBACUser("env-operator", "Env Operator", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("admin chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE conversations SET owner_user_id=? WHERE id=?`, admin.ID, conv.ID); err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetEnvironmentMemberRole(env.ID, operator.ID, "editor"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{
		EnvironmentID: env.ID, ApprovalMode: database.EnvironmentApprovalRequired,
	}, admin.ID, -1); err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(operator.ID, operator.Username, database.RBACScopeAssigned, map[string]bool{
		"agent:local-execute": true,
		"project:read":        true,
	})
	authorizer := mcpToolAuthorizer(db)
	newCtx := func(execID string) context.Context {
		return authctx.WithPrincipal(mcp.WithMCPExecutionID(mcp.WithMCPConversationID(context.Background(), conv.ID), execID), principal)
	}

	args := map[string]interface{}{"target": "10.0.0.7"}
	ctx := newCtx("exec-approve-1")
	if err := authorizer(ctx, "nmap", args); err == nil {
		t.Fatal("first call should be held")
	}
	approvals, err := db.ListEnvironmentApprovals(env.ID, database.EnvironmentApprovalPending, 10)
	if err != nil || len(approvals) != 1 {
		t.Fatalf("approvals = %+v err=%v", approvals, err)
	}
	if approvals[0].RequestedBy != operator.ID || approvals[0].ConversationID != conv.ID {
		t.Fatalf("approval not bound to requester/conversation: %+v", approvals[0])
	}
	if err := db.ApproveForTest(approvals[0].ID, admin.ID); err != nil {
		t.Fatal(err)
	}

	// Quarantine after approval: the capability cannot execute through it.
	if _, err := db.SetEnvironmentCapability(env.ID, "nmap", database.EnvironmentCapabilityDisabled, database.EnvironmentCapabilityTrusted, "", admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(newCtx("exec-quarantined"), "nmap", args); err == nil {
		t.Fatal("quarantined capability should be denied even with an approved call")
	}

	// Re-enable changes the capability version, so the old approval is not reusable.
	if _, err := db.SetEnvironmentCapability(env.ID, "nmap", database.EnvironmentCapabilityAvailable, database.EnvironmentCapabilityTrusted, "", admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(newCtx("exec-reenabled"), "nmap", args); err == nil {
		t.Fatal("old approval must not authorize a different capability version")
	}
	fresh, err := db.ListEnvironmentApprovals(env.ID, database.EnvironmentApprovalPending, 10)
	if err != nil || len(fresh) != 1 {
		t.Fatalf("fresh approvals = %+v err=%v", fresh, err)
	}
	if err := db.ApproveForTest(fresh[0].ID, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(newCtx("exec-final"), "nmap", args); err != nil {
		t.Fatalf("fresh approval should execute: %v", err)
	}

	// Revoking the member removes the access path even for a persisted approval.
	if _, err := db.SetEnvironmentMemberRole(env.ID, operator.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	if err := db.RemoveEnvironmentMember(env.ID, operator.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(newCtx("exec-revoked"), "nmap", args); err == nil {
		t.Fatal("revoked user still executed")
	}
}

func TestDirectEnvironmentHeaderEnforcesPolicyAndRecordsDecisions(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "env-direct.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("env-direct-user", "Direct User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.CreateEnvironment(user.ID, "direct environment", "")
	if err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"agent:local-execute": true})
	newCtx := func(execID string) context.Context {
		ctx := mcp.WithExecutionContext(context.Background(), mcp.NewDirectMCPExecution(user.ID, ""))
		ctx = mcp.WithMCPEnvironmentID(ctx, env.ID)
		ctx = mcp.WithMCPExecutionID(ctx, execID)
		return authctx.WithPrincipal(ctx, principal)
	}
	authorizer := mcpToolAuthorizer(db)
	if err := authorizer(newCtx("exec-direct-1"), "nmap", nil); err != nil {
		t.Fatalf("direct call with an authorized environment should run: %v", err)
	}
	if _, err := db.SetEnvironmentCapability(env.ID, "nmap", database.EnvironmentCapabilityQuarantined, database.EnvironmentCapabilityUnverified, "", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(newCtx("exec-direct-2"), "nmap", nil); err == nil {
		t.Fatal("quarantined capability should be denied on the direct route")
	}
	// Without any environment or engagement, a direct non-metadata call fails closed.
	bare := authctx.WithPrincipal(mcp.WithExecutionContext(context.Background(), mcp.NewDirectMCPExecution(user.ID, "")), principal)
	if err := authorizer(bare, "nmap", nil); err == nil {
		t.Fatal("direct call without environment context should fail closed")
	}
	events, err := db.ListEnvironmentAudit(env.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.EventType] = true
	}
	for _, want := range []string{"execution.authorized", "execution.denied", "capability.updated"} {
		if !seen[want] {
			t.Fatalf("audit missing %s: %+v", want, seen)
		}
	}
	if ok, broken, err := db.VerifyEnvironmentAudit(env.ID); err != nil || !ok {
		t.Fatalf("audit chain verify ok=%v broken=%s err=%v", ok, broken, err)
	}
}

func TestApprovalRequestAndConsumptionAreAudited(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "env-approval-audit.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("env-approval-audit", "Audit User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("audit approval chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{EnvironmentID: env.ID, ApprovalMode: database.EnvironmentApprovalRequired}, user.ID, -1); err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"agent:local-execute": true})
	newCtx := func(execID string) context.Context {
		return authctx.WithPrincipal(mcp.WithMCPExecutionID(mcp.WithMCPConversationID(context.Background(), conv.ID), execID), principal)
	}
	authorizer := mcpToolAuthorizer(db)
	if err := authorizer(newCtx("exec-a1"), "nmap", map[string]interface{}{"target": "1.1.1.1"}); err == nil {
		t.Fatal("required approval should hold")
	}
	pending, _ := db.ListEnvironmentApprovals(env.ID, database.EnvironmentApprovalPending, 10)
	if len(pending) != 1 {
		t.Fatalf("pending = %+v", pending)
	}
	if err := db.ApproveForTest(pending[0].ID, user.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(newCtx("exec-a2"), "nmap", map[string]interface{}{"target": "1.1.1.1"}); err != nil {
		t.Fatalf("approved call should run: %v", err)
	}
	events, _ := db.ListEnvironmentAudit(env.ID, 100)
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.EventType] = true
	}
	for _, want := range []string{"approval.requested", "approval.consumed", "execution.authorized"} {
		if !seen[want] {
			t.Fatalf("audit missing %s: %+v", want, seen)
		}
	}
}

func TestHeldApprovalDoesNotConsumeConcurrencySlot(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "env-held-slot.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("env-held-slot-user", "Held Slot User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("held slot chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{
		EnvironmentID: env.ID, ApprovalMode: database.EnvironmentApprovalRequired, MaxConcurrentExecutions: 1,
	}, user.ID, -1); err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"agent:local-execute": true})
	newCtx := func(execID string) context.Context {
		return authctx.WithPrincipal(mcp.WithMCPExecutionID(mcp.WithMCPConversationID(context.Background(), conv.ID), execID), principal)
	}
	authorizer := mcpToolAuthorizer(db)
	args := map[string]interface{}{"target": "192.0.2.10"}

	// Each held call must release its concurrency slot: with one slot and no
	// real execution running, only the approval gate may refuse them.
	for i := 0; i < 5; i++ {
		err := authorizer(newCtx(fmt.Sprintf("exec-held-%d", i)), "nmap", args)
		if err == nil || !strings.Contains(err.Error(), "approval required") {
			t.Fatalf("held call %d should stop at the approval gate, got %v", i, err)
		}
	}
	pending, err := db.ListEnvironmentApprovals(env.ID, database.EnvironmentApprovalPending, 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending approvals = %d err = %v", len(pending), err)
	}
	if err := db.ApproveForTest(pending[0].ID, user.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(newCtx("exec-held-approved"), "nmap", args); err != nil {
		t.Fatalf("approved call should claim the free slot and run: %v", err)
	}
	if _, err := db.Exec(`UPDATE environment_reservations SET status='released' WHERE execution_id='exec-held-approved' AND status='active'`); err != nil {
		t.Fatal(err)
	}
	var active int
	if err := db.QueryRow(`SELECT COUNT(*) FROM environment_reservations WHERE environment_id=? AND kind='concurrency' AND status='active'`, env.ID).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 0 {
		t.Fatalf("held approvals leaked %d concurrency slots", active)
	}
}

func TestCapabilityLifecycleGatesAgentDispatch(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "env-cap-lifecycle.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("cap-lifecycle-user", "Cap Lifecycle User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("cap lifecycle chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"agent:local-execute": true})
	ctx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), conv.ID), principal)
	authorizer := mcpToolAuthorizer(db)

	if _, err := db.DiscoverEnvironmentCapability(env.ID, "nmap", "builtin", "builtin:nmap", "7.94", "sha256:nmap", nil, user.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(ctx, "nmap", nil); err == nil || !strings.Contains(err.Error(), database.CapabilityStateDiscovered) {
		t.Fatalf("discovered capability should not dispatch: %v", err)
	}
	if _, err := db.InstallEnvironmentCapability(env.ID, "nmap", "", user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.BeginEnvironmentCapabilityValidation(env.ID, "nmap", user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordEnvironmentCapabilityValidation(env.ID, "nmap", true, "checked", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(ctx, "nmap", nil); err == nil || !strings.Contains(err.Error(), database.CapabilityStateUnverified) {
		t.Fatalf("validated capability should not dispatch before approval: %v", err)
	}
	if _, err := db.PromoteEnvironmentCapability(env.ID, "nmap", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(ctx, "nmap", nil); err == nil || !strings.Contains(err.Error(), database.CapabilityStateVerified) {
		t.Fatalf("promoted capability should not dispatch before approval: %v", err)
	}
	if _, err := db.ApproveEnvironmentCapability(env.ID, "nmap", "approved", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(ctx, "nmap", nil); err != nil {
		t.Fatalf("approved capability should dispatch: %v", err)
	}
	if _, err := db.RevokeEnvironmentCapability(env.ID, "nmap", "retired", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(ctx, "nmap", nil); err == nil || !strings.Contains(err.Error(), database.CapabilityStateRevoked) {
		t.Fatalf("revoked capability should not dispatch: %v", err)
	}
}

func TestCapabilityRevisionChangesInvalidateHeldApprovals(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "env-cap-approval.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	user, err := db.CreateRBACUser("cap-approval-user", "Cap Approval User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("cap approval chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{
		EnvironmentID: env.ID, ApprovalMode: database.EnvironmentApprovalRequired,
	}, user.ID, -1); err != nil {
		t.Fatal(err)
	}
	for _, step := range []func() error{
		func() error {
			_, err := db.DiscoverEnvironmentCapability(env.ID, "nmap", "builtin", "builtin:nmap", "7.94", "sha256:nmap", nil, user.ID)
			return err
		},
		func() error { _, err := db.InstallEnvironmentCapability(env.ID, "nmap", "", user.ID); return err },
		func() error { _, err := db.BeginEnvironmentCapabilityValidation(env.ID, "nmap", user.ID); return err },
		func() error {
			_, err := db.RecordEnvironmentCapabilityValidation(env.ID, "nmap", true, "ok", user.ID)
			return err
		},
		func() error { _, err := db.PromoteEnvironmentCapability(env.ID, "nmap", user.ID); return err },
		func() error { _, err := db.ApproveEnvironmentCapability(env.ID, "nmap", "ok", user.ID); return err },
		func() error { _, err := db.ActivateEnvironmentCapability(env.ID, "nmap", user.ID); return err },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAll, map[string]bool{"agent:local-execute": true})
	authorizer := mcpToolAuthorizer(db)
	args := map[string]interface{}{"target": "192.0.2.44"}
	newCtx := func(execID string) context.Context {
		return authctx.WithPrincipal(mcp.WithMCPExecutionID(mcp.WithMCPConversationID(context.Background(), conv.ID), execID), principal)
	}
	if err := authorizer(newCtx("exec-before-quarantine"), "nmap", args); err == nil {
		t.Fatal("call should be held for approval")
	}
	pending, err := db.ListEnvironmentApprovals(env.ID, database.EnvironmentApprovalPending, 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %+v err=%v", pending, err)
	}
	if err := db.ApproveForTest(pending[0].ID, user.ID); err != nil {
		t.Fatal(err)
	}
	// A capability revision change after the decision must invalidate the
	// approval bound to the previous revision.
	if _, err := db.QuarantineEnvironmentCapability(env.ID, "nmap", "revision check", user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RestoreEnvironmentCapability(env.ID, "nmap", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(newCtx("exec-after-revision"), "nmap", args); err == nil {
		t.Fatal("approval bound to the previous capability revision should not execute")
	}
	fresh, err := db.ListEnvironmentApprovals(env.ID, database.EnvironmentApprovalPending, 10)
	if err != nil || len(fresh) != 1 {
		t.Fatalf("fresh pending = %+v err=%v", fresh, err)
	}
	if err := db.ApproveForTest(fresh[0].ID, user.ID); err != nil {
		t.Fatal(err)
	}
	if err := authorizer(newCtx("exec-after-fresh-approval"), "nmap", args); err != nil {
		t.Fatalf("fresh approval should execute: %v", err)
	}
}
