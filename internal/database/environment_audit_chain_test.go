package database

import (
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestEnvironmentAuditChainDetectsTampering(t *testing.T) {
	db, err := NewDB(filepath.Join(t.TempDir(), "audit-chain.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conv, err := db.CreateConversation("audit chat", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i, typ := range []string{"policy.updated", "capability.updated", "approval.approved"} {
		if err := db.AppendEnvironmentAudit(env.ID, "admin", typ, "subject", "{}"); err != nil {
			t.Fatal(err)
		}
		_ = i
		time.Sleep(2 * time.Millisecond)
	}
	if ok, broken, err := db.VerifyEnvironmentAudit(env.ID); err != nil || !ok {
		t.Fatalf("fresh chain verify ok=%v broken=%s err=%v", ok, broken, err)
	}
	events, err := db.ListEnvironmentAudit(env.ID, 10)
	if err != nil || len(events) != 3 {
		t.Fatalf("events=%d err=%v", len(events), err)
	}
	// Modify the middle event: the chain must break at that row.
	middle := events[1]
	if _, err := db.Exec(`UPDATE environment_audit_events SET detail_json='{"tampered":true}' WHERE id=?`, middle.ID); err != nil {
		t.Fatal(err)
	}
	ok, broken, err := db.VerifyEnvironmentAudit(env.ID)
	if err != nil || ok || broken != middle.ID {
		t.Fatalf("tamper verify ok=%v broken=%s (want %s) err=%v", ok, broken, middle.ID, err)
	}
	// Deleting a row also breaks the chain.
	if _, err := db.Exec(`DELETE FROM environment_audit_events WHERE id=?`, events[0].ID); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := db.VerifyEnvironmentAudit(env.ID); ok {
		t.Fatal("deletion was not detected")
	}
}
