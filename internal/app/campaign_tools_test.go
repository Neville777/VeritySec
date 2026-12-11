package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"veritysec/internal/authctx"
	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"

	"go.uber.org/zap"
)

func environmentToolServer(t *testing.T) (*database.DB, *mcp.Server, func(*database.RBACUser, *database.Conversation, map[string]bool, string) context.Context) {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "campaign.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	server := mcp.NewServer(zap.NewNop())
	server.SetToolAuthorizer(mcpToolAuthorizer(db))
	registerEnvironmentTools(server, db)
	ctxFor := func(user *database.RBACUser, conversation *database.Conversation, permissions map[string]bool, scope string) context.Context {
		principal := authctx.NewPrincipal(user.ID, user.Username, scope, permissions)
		return authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), conversation.ID), principal)
	}
	return db, server, ctxFor
}

func toolText(result *mcp.ToolResult) string {
	if result == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range result.Content {
		b.WriteString(part.Text)
	}
	return b.String()
}

func newToolUser(t *testing.T, db *database.DB, name string) (*database.RBACUser, *database.Conversation) {
	t.Helper()
	user, err := db.CreateRBACUser(name, name, "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	conversation, err := db.CreateConversation(name+" chat", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("conversation", conversation.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(user.ID, "conversation", conversation.ID); err != nil {
		t.Fatal(err)
	}
	return user, conversation
}

func TestCampaignCreateBootstrapsEnvironmentWork(t *testing.T) {
	db, server, ctxFor := environmentToolServer(t)
	user, conversation := newToolUser(t, db, "campaigner")
	ctx := ctxFor(user, conversation, map[string]bool{"project:read": true, "project:write": true}, database.RBACScopeAll)

	result, _, err := server.CallTool(ctx, builtin.ToolCampaignCreate, map[string]interface{}{
		"name":                "Acme external assessment",
		"description":         "authorized lab range",
		"objective_title":     "Assess Acme external surface",
		"acceptance_criteria": []interface{}{"all exposed services triaged"},
		"capabilities":        []interface{}{"nmap"},
		"policy":              map[string]interface{}{"approval_mode": "required", "max_concurrent_executions": 2},
		"attach_conversation": true,
		"work_plan": []interface{}{
			map[string]interface{}{"title": "enumerate services", "kind": "investigation", "priority": 10},
			map[string]interface{}{"title": "verify admin panel", "kind": "verification", "depends_on": []interface{}{0.0}},
			map[string]interface{}{"title": "write report", "kind": "reporting", "depends_on": []interface{}{1.0}},
		},
	})
	if err != nil {
		t.Fatalf("campaign_create: %v", err)
	}
	body := toolText(result)
	if result.IsError || !strings.Contains(body, "Campaign created") {
		t.Fatalf("campaign_create failed: %s", body)
	}
	env, err := db.ResolveEnvironmentForConversation(conversation.ID)
	if err != nil {
		t.Fatalf("conversation was not attached: %v", err)
	}
	if env.Name != "Acme external assessment" {
		t.Fatalf("unexpected environment: %s", env.Name)
	}
	objectives, err := db.ListEnvironmentObjectives(env.ID, "", 10)
	if err != nil || len(objectives) != 1 {
		t.Fatalf("objective not created: %v %v", objectives, err)
	}
	if len(objectives[0].AcceptanceCriteria) != 1 {
		t.Fatalf("acceptance criteria lost: %+v", objectives[0])
	}
	items, err := db.ListEnvironmentWorkItems(env.ID, database.WorkItemFilter{IncludeClosed: true}, user.ID, conversation.ID)
	if err != nil || len(items) != 3 {
		t.Fatalf("work plan not created: %v %v", items, err)
	}
	byTitle := map[string]*database.EnvironmentWorkItem{}
	for _, item := range items {
		byTitle[item.Title] = item
	}
	verify := byTitle["verify admin panel"]
	if verify == nil || len(verify.Dependencies) != 1 || verify.Dependencies[0] != byTitle["enumerate services"].ID {
		t.Fatalf("dependency not wired: %+v", verify)
	}
	if verify.Ready {
		t.Fatal("dependent item must not start ready")
	}
	capability, err := db.GetEnvironmentCapability(env.ID, "nmap")
	if err != nil || capability.State != database.CapabilityStateDiscovered {
		t.Fatalf("capability not discovered only: %+v %v", capability, err)
	}
	policy, err := db.GetEnvironmentPolicy(env.ID)
	if err != nil || policy.ApprovalMode != database.EnvironmentApprovalRequired || policy.MaxConcurrentExecutions != 2 {
		t.Fatalf("policy not applied: %+v %v", policy, err)
	}
	events, err := db.ListEnvironmentAudit(env.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	sawCampaign := false
	for _, event := range events {
		if event.EventType == "campaign.created" {
			sawCampaign = true
		}
	}
	if !sawCampaign {
		t.Fatalf("campaign audit event missing: %+v", events)
	}
	workEvents, err := db.ListEnvironmentWorkEvents(env.ID, "", 50)
	if err != nil || len(workEvents) < 4 {
		t.Fatalf("campaign work events missing: %d %v", len(workEvents), err)
	}
}

func TestEnvironmentObjectiveToolLifecycle(t *testing.T) {
	db, server, ctxFor := environmentToolServer(t)
	user, conversation := newToolUser(t, db, "objective-user")
	env, err := db.CreateEnvironment(user.ID, "objective env", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AttachConversationToEnvironment(conversation.ID, env.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	ctx := ctxFor(user, conversation, map[string]bool{"project:read": true, "project:write": true}, database.RBACScopeAll)

	created, _, err := server.CallTool(ctx, builtin.ToolEnvironmentObjective, map[string]interface{}{
		"action": "create", "title": "reduce exposed surface", "acceptance_criteria": []interface{}{"no public admin panels"},
	})
	if err != nil || created.IsError {
		t.Fatalf("create objective: %v %s", err, toolText(created))
	}
	list, _, err := server.CallTool(ctx, builtin.ToolEnvironmentObjective, map[string]interface{}{"action": "list"})
	if err != nil || list.IsError || !strings.Contains(toolText(list), "reduce exposed surface") {
		t.Fatalf("list objective: %v %s", err, toolText(list))
	}
	objectives, err := db.ListEnvironmentObjectives(env.ID, "", 10)
	if err != nil || len(objectives) != 1 {
		t.Fatal(err)
	}
	updated, _, err := server.CallTool(ctx, builtin.ToolEnvironmentObjective, map[string]interface{}{
		"action": "update", "objective_id": objectives[0].ID, "status": "achieved", "if_version": objectives[0].Version,
	})
	if err != nil || updated.IsError || !strings.Contains(toolText(updated), "achieved") {
		t.Fatalf("update objective: %v %s", err, toolText(updated))
	}
	stale, _, err := server.CallTool(ctx, builtin.ToolEnvironmentObjective, map[string]interface{}{
		"action": "update", "objective_id": objectives[0].ID, "status": "active", "if_version": 1,
	})
	if err != nil || !stale.IsError || !strings.Contains(toolText(stale), "version conflict") {
		t.Fatalf("stale version accepted: %v %s", err, toolText(stale))
	}
}

func TestCampaignCreateRejectsInvalidPlanAndForeignEnvironment(t *testing.T) {
	db, server, ctxFor := environmentToolServer(t)
	user, conversation := newToolUser(t, db, "planner")
	ctx := ctxFor(user, conversation, map[string]bool{"project:read": true, "project:write": true}, database.RBACScopeAll)

	invalid, _, err := server.CallTool(ctx, builtin.ToolCampaignCreate, map[string]interface{}{
		"name": "invalid", "objective_title": "goal",
		"work_plan": []interface{}{map[string]interface{}{"title": "first", "depends_on": []interface{}{5.0}}},
	})
	if err != nil || !invalid.IsError {
		t.Fatalf("forward dependency accepted: %v %s", err, toolText(invalid))
	}
	envs, _ := db.ListEnvironments(user.ID)
	if len(envs) != 0 {
		t.Fatalf("invalid plan created an environment: %+v", envs)
	}

	owner, err := db.CreateRBACUser("owner", "owner", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.CreateEnvironment(owner.ID, "owned elsewhere", "")
	if err != nil {
		t.Fatal(err)
	}
	outsider, outsiderChat := newToolUser(t, db, "outsider")
	outsiderCtx := ctxFor(outsider, outsiderChat, map[string]bool{"project:read": true, "project:write": true}, database.RBACScopeAssigned)
	denied, _, err := server.CallTool(outsiderCtx, builtin.ToolCampaignCreate, map[string]interface{}{
		"environment_id": env.ID, "objective_title": "goal", "work_plan": []interface{}{map[string]interface{}{"title": "first"}},
	})
	if err != nil || !denied.IsError || !strings.Contains(toolText(denied), "cannot manage environment") {
		t.Fatalf("foreign environment accepted: %v %s", err, toolText(denied))
	}
}
