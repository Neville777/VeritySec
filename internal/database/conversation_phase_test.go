package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func TestConversationPhaseDefaultsAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.db")
	db, err := NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := db.CreateConversation("legacy", ConversationCreateMeta{})
	if err != nil || legacy.AgentPhase != AgentPhaseInvestigation {
		t.Fatalf("empty meta must be investigation: %+v %v", legacy, err)
	}
	light, err := db.CreateConversation("light", ConversationCreateMeta{AgentPhase: "LIGHT", RoleName: "lightweight"})
	if err != nil || light.AgentPhase != AgentPhaseLight {
		t.Fatalf("light create: %+v %v", light, err)
	}
	// A row written before the column existed has NULL/empty phase semantics.
	if _, err := db.Exec(`UPDATE conversations SET agent_phase = '' WHERE id = ?`, legacy.ID); err != nil {
		t.Fatal(err)
	}
	if p, _ := db.GetConversationAgentPhase(legacy.ID); p != AgentPhaseInvestigation {
		t.Fatalf("legacy phase = %q", p)
	}
	changed, err := db.PromoteConversationToInvestigation(light.ID, "default")
	if err != nil || !changed {
		t.Fatalf("promote: %v %v", changed, err)
	}
	if changed, _ = db.PromoteConversationToInvestigation(light.ID, "other"); changed {
		t.Fatal("second promote must be a no-op")
	}
	if changed, _ = db.PromoteConversationToInvestigation(legacy.ID, "x"); changed {
		t.Fatal("investigation conversation must not be promoted")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db2, err := NewDB(path, zap.NewNop()) // restart
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	got, err := db2.GetConversation(light.ID)
	if err != nil || got.AgentPhase != AgentPhaseInvestigation || got.RoleName != "default" {
		t.Fatalf("after reopen: %+v %v", got, err)
	}
	list, err := db2.ListConversations(10, 0, "", "", "")
	if err != nil || len(list) != 2 {
		t.Fatalf("list: %v %d", err, len(list))
	}
	for _, c := range list {
		if c.AgentPhase == "" {
			t.Fatalf("list must expose phase: %+v", c)
		}
	}
	if err := db2.SetConversationAgentPhase("missing", "light"); err == nil {
		t.Fatal("missing conversation must error")
	}
}

func TestAgentPhaseColumnAddedToLegacyDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "l.db")
	db, err := NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	c, _ := db.CreateConversation("x", ConversationCreateMeta{})
	// Simulate a pre-feature database: drop the column, reopen, reconciliation re-adds it.
	if _, err := db.Exec(`ALTER TABLE conversations DROP COLUMN agent_phase`); err != nil {
		t.Skipf("sqlite cannot drop column: %v", err)
	}
	db.Close()
	db2, err := NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if p, err := db2.GetConversationAgentPhase(c.ID); err != nil || p != AgentPhaseInvestigation {
		t.Fatalf("migrated phase = %q %v", p, err)
	}
}
