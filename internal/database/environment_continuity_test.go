package database

import "testing"

func seedInvestigation(t *testing.T, db *DB, conversationID, caseID string) *Investigation {
	t.Helper()
	inv, err := db.CreateInvestigation(&Investigation{
		ConversationID: conversationID,
		CaseID:         caseID,
		Title:          "Investigation " + caseID,
		Objective:      "establish what happened",
		BudgetTokens:   50000,
	}, []CheckSpec{{CheckID: "collect", Question: "What evidence exists?", Required: true}})
	if err != nil {
		t.Fatalf("create investigation: %v", err)
	}
	return inv
}

func TestEnvironmentSurvivesConversationDeletion(t *testing.T) {
	db := newEnvTestDB(t)
	conv, err := db.CreateConversation("first investigator", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	inv := seedInvestigation(t, db, conv.ID, "case-a")

	if _, err := db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES (?,?,?,?,?,?,?)`,
		"exec-cont-1", "nmap", "{}", "completed", "2026-01-01T00:00:00Z", conv.ID, "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO engagements (id, name, objective, target, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?)`,
		"eng-cont-1", "E", "", "", "active", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO evidence (id, engagement_id, kind, source_tool, title, storage_path, sha256, size_bytes, created_at, origin, tool_execution_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		"ev-cont-1", "eng-cont-1", "scan_output", "nmap", "scan", "p", "h", 10, "2026-01-01T00:00:00Z", "tool", "exec-cont-1"); err != nil {
		t.Fatal(err)
	}

	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if inv.EnvironmentID != env.ID {
		t.Fatalf("investigation stamped to %q, want environment %q", inv.EnvironmentID, env.ID)
	}
	before, err := db.GetEnvironmentSummary(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if before.ActiveInvestigations != 1 || before.ToolExecutionCount != 1 || before.EvidenceCount != 1 {
		t.Fatalf("unexpected pre-delete summary: %+v", before)
	}

	if err := db.DeleteConversation(conv.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := db.GetEnvironment(env.ID); err != nil {
		t.Fatalf("environment must survive conversation deletion: %v", err)
	}
	after, err := db.GetEnvironmentSummary(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.ActiveInvestigations != 1 || after.ToolExecutionCount != 1 || after.EvidenceCount != 1 {
		t.Fatalf("environment state must survive conversation deletion, got %+v", after)
	}
	investigations, err := db.ListEnvironmentInvestigations(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(investigations) != 1 || investigations[0].ID != inv.ID {
		t.Fatalf("expected the original investigation to remain discoverable, got %+v", investigations)
	}
	conversations, err := db.ListEnvironmentConversations(env.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(conversations) != 0 {
		t.Fatalf("deleted conversation must no longer be actively attached, got %+v", conversations)
	}
}

func TestSecondConversationAttachesAndResumesWork(t *testing.T) {
	db := newEnvTestDB(t)
	first, err := db.CreateConversation("first chat", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	original := seedInvestigation(t, db, first.ID, "case-resume")

	second, err := db.CreateConversation("second chat", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AttachConversationToEnvironment(second.ID, env.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	resolved, err := db.ResolveEnvironmentForConversation(second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.ID != env.ID {
		t.Fatalf("second conversation resolved to %q, want shared environment %q", resolved.ID, env.ID)
	}

	discovered, err := db.ListEnvironmentInvestigations(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(discovered) != 1 || discovered[0].ID != original.ID {
		t.Fatalf("second conversation must discover the first investigation, got %+v", discovered)
	}

	continued := seedInvestigation(t, db, second.ID, "case-continued")
	if continued.EnvironmentID != env.ID {
		t.Fatalf("work from the second conversation was stamped to %q, want %q", continued.EnvironmentID, env.ID)
	}
	all, err := db.ListEnvironmentInvestigations(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("expected both investigations in the environment, got %d", len(all))
	}

	if err := db.DetachConversationFromEnvironment(second.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetEnvironment(env.ID); err != nil {
		t.Fatalf("detaching must not delete the environment: %v", err)
	}
	all, err = db.ListEnvironmentInvestigations(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("detaching must not delete accumulated work, got %d investigations", len(all))
	}
}

func TestIndependentEnvironmentNeedsNoProjectOrConversation(t *testing.T) {
	db := newEnvTestDB(t)
	env, err := db.CreateEnvironment("operator-1", "Intel Lab", "persistent analysis space")
	if err != nil {
		t.Fatal(err)
	}
	if env.ID == "" || env.Name != "Intel Lab" {
		t.Fatalf("unexpected environment: %+v", env)
	}
	if env.ProjectID != "" || env.ConversationID != "" {
		t.Fatalf("independent environment must not be backed by a project or conversation: %+v", env)
	}
	summary, err := db.GetEnvironmentSummary(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.FactCount != 0 || summary.ToolExecutionCount != 0 || summary.ActiveInvestigations != 0 {
		t.Fatalf("new independent environment should be empty, got %+v", summary)
	}
	if !db.EnvironmentAccessibleBy(env.ID, "operator-1", RBACScopeOwn) {
		t.Fatal("owner must be able to access the environment")
	}
	if db.EnvironmentAccessibleBy(env.ID, "someone-else", RBACScopeOwn) {
		t.Fatal("non-member must not be able to access an owned environment")
	}
}

func TestProjectEnvironmentHasItsOwnIdentity(t *testing.T) {
	db := newEnvTestDB(t)
	project, err := db.CreateProject(&Project{Name: "Owned Project"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("project chat", ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if env.ID == project.ID {
		t.Fatal("environment identity must not be the project ID")
	}
	if env.ProjectID != project.ID {
		t.Fatalf("project link missing: env.ProjectID=%q", env.ProjectID)
	}
}
