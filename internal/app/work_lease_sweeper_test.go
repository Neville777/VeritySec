package app

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/logger"
	"veritysec/internal/security"

	"go.uber.org/zap"
)

func TestAppSweeperReclaimsExpiredWorkLeases(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Database.Path = filepath.Join(dir, "conversations.db")
	cfg.Database.KnowledgeDBPath = filepath.Join(dir, "knowledge.db")
	cfg.Security.ToolsDir = filepath.Join(dir, "tools")
	cfg.Knowledge.BasePath = filepath.Join(dir, "knowledge_base")
	cfg.Knowledge.Enabled = false
	cfg.Log.Level = "error"

	seed, err := database.NewDB(cfg.Database.Path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.BootstrapRBAC("", security.PermissionCatalog); err != nil {
		t.Fatal(err)
	}
	seed.Close()

	application, err := New(cfg, logger.New("error", "stdout"), "")
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	t.Cleanup(application.Shutdown)

	env, err := application.db.CreateEnvironment("alice", "sweeper", "")
	if err != nil {
		t.Fatal(err)
	}
	conversation, err := application.db.CreateConversation("sweeper", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	expired, err := application.db.CreateEnvironmentWorkItem(env.ID, database.CreateWorkItemInput{Title: "expired"}, "alice", conversation.ID)
	if err != nil {
		t.Fatal(err)
	}
	live, err := application.db.CreateEnvironmentWorkItem(env.ID, database.CreateWorkItemInput{Title: "live"}, "alice", conversation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := application.db.ClaimEnvironmentWorkItem(env.ID, expired.ID, "alice", conversation.ID, "", 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if _, err := application.db.ClaimEnvironmentWorkItem(env.ID, live.ID, "alice", conversation.ID, "", time.Hour); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)

	application.sweepExpiredWork(context.Background())

	loaded, err := application.db.GetEnvironmentWorkItem(env.ID, expired.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Status != database.WorkStatusOpen {
		t.Fatalf("sweeper did not reclaim the expired lease: %+v", loaded)
	}
	loaded, err = application.db.GetEnvironmentWorkItem(env.ID, live.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Status != database.WorkStatusClaimed {
		t.Fatalf("sweeper reclaimed a live lease: %+v", loaded)
	}
	events, err := application.db.ListEnvironmentWorkEvents(env.ID, expired.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.EventType == "work.lease_expired" && event.Actor == "system:lease-sweeper" {
			found = true
		}
	}
	if !found {
		t.Fatalf("sweeper event missing: %+v", events)
	}
}
