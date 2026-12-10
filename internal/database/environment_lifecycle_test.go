package database

import "testing"

func TestAttackChainSurvivesConversationDeletion(t *testing.T) {
	db := newEnvTestDB(t)
	conv, err := db.CreateConversation("attack chain chat", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveAttackChainNode(conv.ID, "node-1", "tool", "nmap", "", "{}", 10); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveAttackChainNode(conv.ID, "node-2", "vulnerability", "CVE", "", "{}", 20); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveAttackChainEdge(conv.ID, "edge-1", "node-1", "node-2", "leads_to", 1); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteConversation(conv.ID); err != nil {
		t.Fatal(err)
	}
	nodes, err := db.LoadEnvironmentAttackChainNodes(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 {
		t.Fatalf("attack chain nodes did not survive: %+v", nodes)
	}
	edges, err := db.LoadEnvironmentAttackChainEdges(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 1 {
		t.Fatalf("attack chain edges did not survive: %+v", edges)
	}
	var conversationID string
	if err := db.QueryRow(`SELECT COALESCE(conversation_id,'') FROM attack_chain_nodes WHERE id='node-1'`).Scan(&conversationID); err != nil {
		t.Fatal(err)
	}
	if conversationID != "" {
		t.Fatalf("node should be detached from its deleted conversation, got %q", conversationID)
	}
}

func TestFactsAndEdgesSurviveProjectDeletion(t *testing.T) {
	db := newEnvTestDB(t)
	project, err := db.CreateProject(&Project{Name: "Fact Project"})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.getOrCreateProjectEnvironment(project.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"fact/a", "fact/b"} {
		if _, err := db.UpsertProjectFact(&ProjectFact{ProjectID: project.ID, FactKey: key, Summary: key, Confidence: "confirmed"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.ReplaceOutgoingProjectFactEdges(project.ID, "fact/a", "", []ProjectFactEdgeInput{{To: "fact/b", Type: "supports"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteProject(project.ID); err != nil {
		t.Fatal(err)
	}
	facts, err := db.ListEnvironmentFacts(env.ID, 10)
	if err != nil || len(facts) != 2 {
		t.Fatalf("facts did not survive project deletion: %+v err=%v", facts, err)
	}
	for _, f := range facts {
		if f.ProjectID != "" {
			t.Fatalf("deleted project id should be cleared, got %q", f.ProjectID)
		}
	}
	edges, err := db.ListEnvironmentFactEdges(env.ID)
	if err != nil || len(edges) != 1 {
		t.Fatalf("fact edges did not survive project deletion: %+v err=%v", edges, err)
	}
}

func TestAssetUpsertStampsAndKeepsEnvironment(t *testing.T) {
	db := newEnvTestDB(t)
	project, err := db.CreateProject(&Project{Name: "Asset Lifecycle"})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.getOrCreateProjectEnvironment(project.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := db.UpsertAssets([]*Asset{{ProjectID: project.ID, Host: "asset.lifecycle", IP: "10.9.9.9", Status: "active"}}, "owner-1"); err != nil {
			t.Fatalf("upsert %d: %v", i+1, err)
		}
	}
	var stored string
	if err := db.QueryRow(`SELECT COALESCE(environment_id,'') FROM assets WHERE project_id=?`, project.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != env.ID {
		t.Fatalf("asset environment = %q, want %q", stored, env.ID)
	}
}

func TestProjectlessAssetScanStampsConversationEnvironment(t *testing.T) {
	db := newEnvTestDB(t)
	conv, err := db.CreateConversation("projectless asset scan", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertAssets([]*Asset{{Host: "scan.example", IP: "10.4.4.4", Status: "active"}}, "owner-1", true); err != nil {
		t.Fatal(err)
	}
	var assetID string
	if err := db.QueryRow(`SELECT id FROM assets WHERE host='scan.example'`).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkAssetScanned(assetID, conv.ID, "", "", RBACListAccess{Scope: RBACScopeAll}); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := db.QueryRow(`SELECT COALESCE(environment_id,'') FROM assets WHERE id=?`, assetID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != env.ID {
		t.Fatalf("projectless scanned asset environment = %q, want %q", stored, env.ID)
	}
}

func TestProjectlessEngagementInheritsConversationEnvironment(t *testing.T) {
	db := newEnvTestDB(t)
	conv, err := db.CreateConversation("projectless work", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := db.CreateEngagement(&Engagement{Name: "Projectless", ConversationID: conv.ID, Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	if eng.EnvironmentID != env.ID {
		t.Fatalf("engagement environment = %q, want %q", eng.EnvironmentID, env.ID)
	}
	ev := NewEvidenceRecord(eng.ID)
	ev.Kind, ev.Origin, ev.Title, ev.StoragePath, ev.SHA256, ev.SizeBytes = EvidenceOther, EvidenceOriginManual, "evidence", "p", "h", 1
	if err := db.InsertEvidence(ev); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetEvidence(ev.ID)
	if err != nil || stored.EnvironmentID != env.ID {
		t.Fatalf("projectless evidence environment = %+v err=%v", stored, err)
	}
	hyp, err := db.CreateHypothesis(&Hypothesis{EngagementID: eng.ID, Title: "h", CreatedBy: "human"})
	if err != nil {
		t.Fatal(err)
	}
	var hypothesisEnv string
	if err := db.QueryRow(`SELECT COALESCE(environment_id,'') FROM hypotheses WHERE id=?`, hyp.ID).Scan(&hypothesisEnv); err != nil {
		t.Fatal(err)
	}
	if hypothesisEnv != env.ID {
		t.Fatalf("hypothesis environment = %q, want %q", hypothesisEnv, env.ID)
	}
}

func TestUnlinkProjectKeepsConversationInEnvironment(t *testing.T) {
	db := newEnvTestDB(t)
	project, err := db.CreateProject(&Project{Name: "Unlink Project"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("unlink chat", ConversationCreateMeta{ProjectID: project.ID})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetConversationProjectID(conv.ID, ""); err != nil {
		t.Fatal(err)
	}
	resolved, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.ID != env.ID {
		t.Fatalf("unlink moved the conversation from %q to %q", env.ID, resolved.ID)
	}
}

func TestUnlinkedEnvironmentIsPrivateToItsOwner(t *testing.T) {
	db := newEnvTestDB(t)
	env, err := db.CreateEnvironment("owner-1", "Private", "")
	if err != nil {
		t.Fatal(err)
	}
	if db.EnvironmentAccessibleBy(env.ID, "stranger", RBACScopeOwn) {
		t.Fatal("an unlinked environment must not be visible to every authenticated user")
	}
	if _, err := db.Exec(`DELETE FROM environment_members WHERE environment_id=?`, env.ID); err != nil {
		t.Fatal(err)
	}
	if !db.EnvironmentAccessibleBy(env.ID, "owner-1", RBACScopeOwn) {
		t.Fatal("the owner must retain access without a member row")
	}
}

func TestEnvironmentMemberRolesControlManagement(t *testing.T) {
	db := newEnvTestDB(t)
	env, err := db.CreateEnvironment("owner-1", "Shared", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO environment_members (environment_id, user_id, role, created_at) VALUES (?,?, 'viewer', CURRENT_TIMESTAMP)`, env.ID, "viewer-1"); err != nil {
		t.Fatal(err)
	}
	if !db.UserCanManageEnvironment(env.ID, "owner-1", RBACScopeOwn) {
		t.Fatal("owner must manage the environment")
	}
	if db.UserCanManageEnvironment(env.ID, "viewer-1", RBACScopeOwn) {
		t.Fatal("viewer must not change environment attachments")
	}
	if !db.EnvironmentAccessibleBy(env.ID, "viewer-1", RBACScopeOwn) {
		t.Fatal("viewer must still read the environment")
	}
	if _, err := db.Exec(`UPDATE environment_members SET role='editor' WHERE environment_id=? AND user_id=?`, env.ID, "viewer-1"); err != nil {
		t.Fatal(err)
	}
	if !db.UserCanManageEnvironment(env.ID, "viewer-1", RBACScopeOwn) {
		t.Fatal("editor must manage the environment")
	}
}
