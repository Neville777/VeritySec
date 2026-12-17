package database

import "testing"

func TestEnvironmentMigrationIsIdempotent(t *testing.T) {
	db := newEnvTestDB(t)
	project, err := db.CreateProject(&Project{Name: "Idempotent Project"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("idempotent chat", ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateInvestigation(&Investigation{
		ConversationID: conv.ID, CaseID: "IDEM-1", Title: "idempotent", BudgetTokens: 10,
	}, []CheckSpec{{CheckID: "c1", Question: "q", Required: true}}); err != nil {
		t.Fatal(err)
	}

	counts := func() (envs, links, attachments int) {
		db.QueryRow(`SELECT COUNT(*) FROM environments`).Scan(&envs)
		db.QueryRow(`SELECT COUNT(*) FROM environment_projects`).Scan(&links)
		db.QueryRow(`SELECT COUNT(*) FROM environment_conversations WHERE detached_at IS NULL`).Scan(&attachments)
		return
	}
	envs, links, attachments := counts()
	for i := 0; i < 3; i++ {
		if err := db.initEnvironments(); err != nil {
			t.Fatalf("migration pass %d: %v", i+1, err)
		}
	}
	envs2, links2, attachments2 := counts()
	if envs2 != envs || links2 != links || attachments2 != attachments {
		t.Fatalf("migration not idempotent: before=(%d,%d,%d) after=(%d,%d,%d)", envs, links, attachments, envs2, links2, attachments2)
	}
	var projectEnvs, activeAttachments int
	db.QueryRow(`SELECT COUNT(*) FROM environment_projects WHERE project_id=?`, project.ID).Scan(&projectEnvs)
	db.QueryRow(`SELECT COUNT(*) FROM environment_conversations WHERE conversation_id=? AND detached_at IS NULL`, conv.ID).Scan(&activeAttachments)
	if projectEnvs != 1 || activeAttachments != 1 {
		t.Fatalf("duplicate links after repeated migration: project_links=%d active_attachments=%d", projectEnvs, activeAttachments)
	}
	if got, _ := db.GetEnvironment(env.ID); got == nil {
		t.Fatal("environment disappeared after repeated migration")
	}
}

func TestProjectDeletionKeepsEnvironmentInvestigationAndEvidence(t *testing.T) {
	db := newEnvTestDB(t)
	project, err := db.CreateProject(&Project{Name: "Deletable Project"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("deletable chat", ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := db.CreateInvestigation(&Investigation{
		ConversationID: conv.ID, ProjectID: project.ID, CaseID: "DEL-1", Title: "survive", BudgetTokens: 10,
	}, []CheckSpec{{CheckID: "c1", Question: "q", Required: true}})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := db.CreateEngagement(&Engagement{Name: "Deletable Engagement", ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	ev := NewEvidenceRecord(eng.ID)
	ev.Kind, ev.Origin, ev.Title, ev.StoragePath, ev.SHA256, ev.SizeBytes = EvidenceOther, EvidenceOriginManual, "evidence", "p", "h", 1
	if err := db.InsertEvidence(ev); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertProjectFact(&ProjectFact{ProjectID: project.ID, FactKey: "audit/delete", Summary: "fact", Confidence: "confirmed"}); err != nil {
		t.Fatal(err)
	}

	if err := db.DeleteProject(project.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := db.GetEnvironment(env.ID); err != nil {
		t.Fatalf("environment must survive project deletion: %v", err)
	}
	stored, err := db.GetInvestigation(inv.ID)
	if err != nil || stored.EnvironmentID != env.ID {
		t.Fatalf("investigation must retain its environment: %+v err=%v", stored, err)
	}
	storedEv, err := db.GetEvidence(ev.ID)
	if err != nil || storedEv.EnvironmentID != env.ID {
		t.Fatalf("evidence must retain its environment: %+v err=%v", storedEv, err)
	}
	var links int
	db.QueryRow(`SELECT COUNT(*) FROM environment_projects WHERE environment_id=?`, env.ID).Scan(&links)
	if links != 0 {
		t.Fatalf("project link should be removed, got %d", links)
	}
	// Facts survive project deletion as environment-owned knowledge.
	var facts int
	db.QueryRow(`SELECT COUNT(*) FROM project_facts WHERE environment_id=?`, env.ID).Scan(&facts)
	if facts != 1 {
		t.Fatalf("expected the fact to survive project deletion, got %d facts", facts)
	}
	learned, err := db.ListEnvironmentFacts(env.ID, 10)
	if err != nil || len(learned) != 1 || learned[0].FactKey != "audit/delete" || learned[0].ProjectID != "" {
		t.Fatalf("environment facts = %+v err=%v", learned, err)
	}
}

func TestMigrationLeavesUnresolvableInvestigationsUnowned(t *testing.T) {
	db := newEnvTestDB(t)
	if _, err := db.Exec(`INSERT INTO investigations (id, conversation_id, case_id, title, status, created_at, updated_at)
		VALUES ('orphan-inv', 'missing-conversation', 'ORPHAN', 'orphan', 'running', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := db.backfillAllEnvironmentState(); err != nil {
		t.Fatal(err)
	}
	var envID string
	db.QueryRow(`SELECT COALESCE(environment_id,'') FROM investigations WHERE id='orphan-inv'`).Scan(&envID)
	if envID != "" {
		t.Fatalf("unresolvable investigation was assigned to an arbitrary environment %q", envID)
	}
}

// A deleted project leaves its legacy environments.project_id pointer in place.
// Startup migration must not re-create an environment_projects link for a
// project that no longer exists: the foreign key would abort the next start.
func TestMigrationSkipsEnvironmentsWhoseProjectWasDeleted(t *testing.T) {
	db := newEnvTestDB(t)
	project, err := db.CreateProject(&Project{Name: "Deleted Project"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("deleted project chat", ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteProject(project.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.initEnvironments(); err != nil {
		t.Fatalf("startup migration failed after project deletion: %v", err)
	}
	if _, err := db.GetEnvironment(env.ID); err != nil {
		t.Fatalf("environment disappeared: %v", err)
	}
	var links int
	if err := db.QueryRow(`SELECT COUNT(*) FROM environment_projects WHERE environment_id = ?`, env.ID).Scan(&links); err != nil {
		t.Fatal(err)
	}
	if links != 0 {
		t.Fatalf("stale project link re-created: %d", links)
	}
}

func TestAssetCreationStampsEnvironment(t *testing.T) {
	db := newEnvTestDB(t)
	project, err := db.CreateProject(&Project{Name: "Asset Project"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertAssets([]*Asset{{ProjectID: project.ID, Host: "asset.example", IP: "10.1.2.3", Status: "active"}}, "owner-1"); err != nil {
		t.Fatal(err)
	}
	var envID string
	db.QueryRow(`SELECT COALESCE(environment_id,'') FROM assets WHERE project_id=?`, project.ID).Scan(&envID)
	if envID == "" {
		t.Fatal("asset was not stamped with its project's environment")
	}
	var linked string
	db.QueryRow(`SELECT environment_id FROM environment_projects WHERE project_id=?`, project.ID).Scan(&linked)
	if linked != envID {
		t.Fatalf("asset environment %q is not the linked project environment %q", envID, linked)
	}
}

func TestProjectlessEngagementEvidenceHasNoEnvironment(t *testing.T) {
	db := newEnvTestDB(t)
	eng, err := db.CreateEngagement(&Engagement{Name: "Projectless Engagement"})
	if err != nil {
		t.Fatal(err)
	}
	ev := NewEvidenceRecord(eng.ID)
	ev.Kind, ev.Origin, ev.Title, ev.StoragePath, ev.SHA256, ev.SizeBytes = EvidenceOther, EvidenceOriginManual, "evidence", "p", "h", 1
	if err := db.InsertEvidence(ev); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetEvidence(ev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.EnvironmentID != "" {
		t.Fatalf("projectless evidence unexpectedly has environment %q", stored.EnvironmentID)
	}
}

func TestLinkProjectToEnvironmentPreservesArtifacts(t *testing.T) {
	db := newEnvTestDB(t)
	conv, err := db.CreateConversation("unbound investigation", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	project, err := db.CreateProject(&Project{Name: "Techno Brain"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.BeginEnvironmentArtifact(&EnvironmentArtifact{ID: "art-link-1", EnvironmentID: env.ID, ConversationID: conv.ID}); err != nil {
		t.Fatal(err)
	}

	if err := db.LinkProjectToEnvironment(env.ID, project.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.LinkProjectToEnvironment(env.ID, project.ID); err != nil {
		t.Fatalf("link must be idempotent: %v", err)
	}
	updated, err := db.GetEnvironment(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ProjectID != project.ID {
		t.Fatalf("environment project = %q, want %q", updated.ProjectID, project.ID)
	}
	art, err := db.GetEnvironmentArtifact(env.ID, "art-link-1")
	if err != nil {
		t.Fatal(err)
	}
	if art.ProjectID != project.ID {
		t.Fatalf("artifact project = %q, want %q", art.ProjectID, project.ID)
	}

	otherProject, err := db.CreateProject(&Project{Name: "Other project"})
	if err != nil {
		t.Fatal(err)
	}
	otherEnv, err := db.CreateEnvironment("", "Other environment", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.LinkProjectToEnvironment(otherEnv.ID, otherProject.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.LinkProjectToEnvironment(env.ID, otherProject.ID); err == nil {
		t.Fatal("project linked to two environments")
	}
}
