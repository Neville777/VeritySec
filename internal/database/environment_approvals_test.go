package database

import (
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestEnvironmentApprovalLifecycle(t *testing.T) {
	db, err := NewDB(filepath.Join(t.TempDir(), "env-approvals.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	conv, err := db.CreateConversation("approval chat", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	hash := HashApprovalArguments(map[string]interface{}{"target": "example.test"})

	first, created, err := db.RequestEnvironmentApproval(env.ID, conv.ID, "http_probe", hash, now, time.Hour)
	if err != nil || !created {
		t.Fatalf("first request created=%v err=%v", created, err)
	}
	again, created, err := db.RequestEnvironmentApproval(env.ID, conv.ID, "http_probe", hash, now, time.Hour)
	if err != nil || created || again.ID != first.ID {
		t.Fatalf("retry should reuse request: id=%s created=%v err=%v", again.ID, created, err)
	}
	if ok, err := db.ConsumeEnvironmentApproval(env.ID, "http_probe", hash, now); err != nil || ok {
		t.Fatalf("pending approval must not be consumable: ok=%v err=%v", ok, err)
	}
	if _, err := db.DecideEnvironmentApproval(first.ID, true, "admin-1", "ok", now, time.Hour); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ConsumeEnvironmentApproval(env.ID, "http_probe", hash, now); err != nil || !ok {
		t.Fatalf("approved approval should be consumable: ok=%v err=%v", ok, err)
	}
	if ok, _ := db.ConsumeEnvironmentApproval(env.ID, "http_probe", hash, now); ok {
		t.Fatal("an approval must be consumed exactly once")
	}
	if _, err := db.DecideEnvironmentApproval(first.ID, false, "admin-1", "", now, time.Hour); err != ErrEnvironmentApprovalDecided {
		t.Fatalf("deciding twice = %v", err)
	}
	if _, err := db.ConsumeEnvironmentApproval(env.ID, "http_probe", HashApprovalArguments(map[string]interface{}{"target": "other.test"}), now); err != nil {
		t.Fatal(err)
	}
}
