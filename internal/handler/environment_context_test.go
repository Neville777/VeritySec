package handler

import (
	"strings"
	"testing"

	"veritysec/internal/database"

	"go.uber.org/zap"
)

func TestEnvironmentContextBlockProjectsAccumulatedWork(t *testing.T) {
	f := newEnvAuthFixture(t)
	project, err := f.db.CreateProject(&database.Project{Name: "context project"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := f.db.CreateConversation("first investigation chat", database.ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`UPDATE conversations SET owner_user_id=? WHERE id=?`, f.admin.ID, first.ID); err != nil {
		t.Fatal(err)
	}
	env, err := f.db.ResolveEnvironmentForConversation(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	inv := createAuthInvestigation(t, f.db, first.ID, project.ID, "")
	if _, err := f.db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, conversation_id, start_time)
		VALUES ('exec-context-1', 'execute-python-script', '{}', 'completed', ?, CURRENT_TIMESTAMP)`, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.UpsertProjectFact(&database.ProjectFact{
		ProjectID: project.ID, FactKey: "context/exposure", Summary: "port 443 is internet-facing", Confidence: "confirmed",
	}); err != nil {
		t.Fatal(err)
	}

	second := createOwnedConversation(t, f.db, "continuation chat", f.admin.ID)
	if _, err := f.db.AttachConversationToEnvironment(second.ID, env.ID, f.admin.ID); err != nil {
		t.Fatal(err)
	}
	h := &AgentHandler{db: f.db, logger: zap.NewNop()}
	block := h.environmentContextBlock(second.ID)
	for _, want := range []string{"<environment_context>", env.ID, inv.Title, "context/exposure", "port 443 is internet-facing", "persistent environment", "recent_activity", "exec-context-1"} {
		if !strings.Contains(block, want) {
			t.Fatalf("environment context missing %q:\n%s", want, block)
		}
	}

	other := createOwnedConversation(t, f.db, "unrelated operator chat", f.operator.ID)
	otherBlock := h.environmentContextBlock(other.ID)
	if strings.Contains(otherBlock, inv.Title) || strings.Contains(otherBlock, env.ID) {
		t.Fatalf("an unrelated conversation must not inherit another user's environment work:\n%s", otherBlock)
	}
}
