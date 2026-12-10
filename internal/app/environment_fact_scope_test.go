package app

import (
	"context"
	"path/filepath"
	"testing"

	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestProjectFactToolsUseEnvironmentProjectWhenConversationUnbound(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "fact-scope.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	user, err := db.CreateRBACUser("fact-scope", "Fact Scope", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	project, err := db.CreateProject(&database.Project{Name: "environment work"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(user.ID, "project", project.ID); err != nil {
		t.Fatal(err)
	}
	conversation, err := db.CreateConversation("environment chat", database.ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AssignResourceToUser(user.ID, "conversation", conversation.ID); err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conversation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetConversationProjectID(conversation.ID, ""); err != nil {
		t.Fatal(err)
	}

	principal := authctx.NewPrincipal(user.ID, user.Username, database.RBACScopeAssigned, map[string]bool{
		"project:read": true, "project:write": true,
	})
	ctx := authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), conversation.ID), principal)
	got, err := projectIDFromConversation(db, ctx)
	if err != nil {
		t.Fatalf("projectIDFromConversation: %v", err)
	}
	if got != project.ID {
		t.Fatalf("expected environment project %s, got %s", project.ID, got)
	}

	cfg := &config.Config{Project: config.ProjectConfig{Enabled: true}}
	server := mcp.NewServer(zap.NewNop())
	server.SetToolAuthorizer(mcpToolAuthorizer(db))
	registerProjectFactTools(server, db, cfg, zap.NewNop())
	result, _, err := server.CallTool(ctx, builtin.ToolUpsertProjectFact, map[string]interface{}{
		"fact_key":   "target/environment-scope",
		"category":   "target",
		"summary":    "fact recorded from an environment-attached, project-unbound conversation",
		"confidence": "confirmed",
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("upsert result=%#v err=%v", result, err)
	}
	fact, err := db.GetProjectFactByKey(project.ID, "target/environment-scope")
	if err != nil {
		t.Fatal(err)
	}
	if fact.SourceConversationID != conversation.ID {
		t.Fatalf("expected source conversation %s, got %q", conversation.ID, fact.SourceConversationID)
	}
	envFacts, err := db.ListEnvironmentFacts(env.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range envFacts {
		if f.ID == fact.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("fact %s is not listed in environment %s", fact.ID, env.ID)
	}
	_ = user
}

func TestReadEvidenceByExecutionIDWithoutEvidenceIDDoesNotPanic(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "read-evidence.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	server := mcp.NewServer(zap.NewNop())
	registerReadEvidenceTool(server, db, t.TempDir())
	result, _, err := server.CallTool(context.Background(), ReadEvidenceToolName, map[string]interface{}{
		"execution_id": "missing-execution",
	})
	if err != nil || result == nil {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	if !result.IsError {
		t.Fatalf("expected an error result for a missing execution, got %#v", result)
	}
}
