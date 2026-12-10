package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func newEnvTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "env.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// The core property: a conversation with NO project still gets a durable environment.
func TestResolveEnvironmentForUnboundConversationAutoCreates(t *testing.T) {
	db := newEnvTestDB(t)
	conv, err := db.CreateConversation("ad-hoc scan", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}

	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatalf("unbound conversation must resolve to an environment: %v", err)
	}
	if env.ID == "" {
		t.Fatal("environment has no ID")
	}
	if env.ConversationID != conv.ID {
		t.Fatalf("expected conversation_id=%s, got %q", conv.ID, env.ConversationID)
	}
	if env.ProjectID != "" {
		t.Fatalf("unbound conversation environment must not have a project_id, got %q", env.ProjectID)
	}
	if env.Name != "ad-hoc scan" {
		t.Fatalf("environment should take the conversation title, got %q", env.Name)
	}
	found := false
	for _, id := range env.Conversations {
		if id == conv.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("resolved environment must list its attached conversation: %+v", env.Conversations)
	}

	// Resolving again must return the same environment (idempotent).
	again, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != env.ID {
		t.Fatalf("second resolution created a new environment: %s vs %s", again.ID, env.ID)
	}
}

// A bound conversation resolves to the project's shared environment.
func TestResolveEnvironmentForBoundConversationUsesProject(t *testing.T) {
	db := newEnvTestDB(t)
	p, _ := db.CreateProject(&Project{Name: "Shared Engagement"})
	conv, _ := db.CreateConversation("work chat", ConversationCreateMeta{ProjectID: p.ID})

	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if env.ProjectID != p.ID {
		t.Fatalf("bound conversation must resolve to the project environment, got project_id=%q", env.ProjectID)
	}
	if env.ConversationID != "" {
		t.Fatalf("shared project environment must not be conversation-scoped, got conversation_id=%q", env.ConversationID)
	}

	// A second conversation in the same project resolves to the SAME environment.
	conv2, _ := db.CreateConversation("second chat", ConversationCreateMeta{ProjectID: p.ID})
	env2, _ := db.ResolveEnvironmentForConversation(conv2.ID)
	if env2.ID != env.ID {
		t.Fatalf("two bound conversations must share one environment: %s vs %s", env2.ID, env.ID)
	}
}

// An unbound chat's work must show up in the environment summary.
func TestConversationEnvironmentSummaryCountsWork(t *testing.T) {
	db := newEnvTestDB(t)
	conv, _ := db.CreateConversation("projectless work", ConversationCreateMeta{})

	// Produce work in this conversation: a tool execution and an investigation.
	if _, err := db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES (?,?,?,?,?,?,?)`,
		"exec-env-1", "nmap", "{}", "completed", "2026-01-01T00:00:00Z", conv.ID, "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateInvestigation(
		&Investigation{ConversationID: conv.ID, CaseID: "c1", Title: "T", BudgetTokens: 50000},
		[]CheckSpec{{CheckID: "A", Question: "q", Required: true}},
	); err != nil {
		t.Fatal(err)
	}

	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	summary, err := db.GetEnvironmentSummary(env.ID)
	if err != nil {
		t.Fatalf("summary error: %v", err)
	}
	if summary.ToolExecutionCount != 1 {
		t.Fatalf("expected 1 tool execution in capability usage, got %d", summary.ToolExecutionCount)
	}
	if summary.ActiveInvestigations != 1 {
		t.Fatalf("expected 1 active investigation in work memory, got %d", summary.ActiveInvestigations)
	}
	if summary.ActiveBudgetTokens != 50000 {
		t.Fatalf("expected 50000 budget tokens in governance, got %d", summary.ActiveBudgetTokens)
	}
}

// Evidence produced by tools in a project-less chat is visible in knowledge memory.
func TestConversationEnvironmentSummaryCountsToolEvidence(t *testing.T) {
	db := newEnvTestDB(t)
	conv, _ := db.CreateConversation("evidence chat", ConversationCreateMeta{})

	// Tool execution + evidence linked to that execution.
	db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES (?,?,?,?,?,?,?)`,
		"exec-env-2", "nmap", "{}", "completed", "2026-01-01T00:00:00Z", conv.ID, "2026-01-01T00:00:00Z")
	// Evidence needs an engagement — create one without a project (engagements.project_id is nullable).
	db.Exec(`INSERT INTO engagements (id, name, objective, target, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?)`,
		"eng-env-1", "E", "", "", "active", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
	db.Exec(`INSERT INTO evidence (id, engagement_id, kind, source_tool, title, storage_path, sha256, size_bytes, created_at, origin, tool_execution_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		"ev-env-1", "eng-env-1", "scan_output", "nmap", "scan", "p", "h", 10, "2026-01-01T00:00:00Z", "tool", "exec-env-2")

	env, _ := db.ResolveEnvironmentForConversation(conv.ID)
	summary, err := db.GetEnvironmentSummary(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.EvidenceCount != 1 {
		t.Fatalf("expected tool-produced evidence in knowledge memory, got %d", summary.EvidenceCount)
	}
}

// Binding a chat to a project later: resolution switches to the shared environment.
func TestConversationBoundLaterResolvesToProject(t *testing.T) {
	db := newEnvTestDB(t)
	conv, _ := db.CreateConversation("later binding", ConversationCreateMeta{})

	// Unbound first: conversation env.
	env1, _ := db.ResolveEnvironmentForConversation(conv.ID)
	if env1.ConversationID != conv.ID {
		t.Fatal("expected conversation env before binding")
	}

	// Bind to a project.
	p, _ := db.CreateProject(&Project{Name: "P"})
	if err := db.SetConversationProjectID(conv.ID, p.ID); err != nil {
		t.Fatal(err)
	}
	env2, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if env2.ProjectID != p.ID {
		t.Fatalf("after binding, environment must be project-backed, got project_id=%q", env2.ProjectID)
	}
}

func TestGetEnvironmentByID(t *testing.T) {
	db := newEnvTestDB(t)
	conv, _ := db.CreateConversation("env by id", ConversationCreateMeta{})
	env, _ := db.ResolveEnvironmentForConversation(conv.ID)

	got, err := db.GetEnvironment(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != env.ID {
		t.Fatalf("expected %s, got %s", env.ID, got.ID)
	}
	if _, err := db.GetEnvironment("nonexistent"); err == nil {
		t.Fatal("expected not-found error")
	}
}

func TestListEnvironmentsReturnsRows(t *testing.T) {
	db := newEnvTestDB(t)
	conv, _ := db.CreateConversation("list me", ConversationCreateMeta{})
	db.ResolveEnvironmentForConversation(conv.ID)

	envs, err := db.ListEnvironments("active")
	if err != nil {
		t.Fatal(err)
	}
	if len(envs) != 1 {
		t.Fatalf("expected 1 environment, got %d", len(envs))
	}
}
