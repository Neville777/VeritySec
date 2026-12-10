package app

import (
	"context"
	"path/filepath"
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
	ctx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), conv.ID), principal)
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
