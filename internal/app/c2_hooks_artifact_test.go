package app

import (
	"path/filepath"
	"testing"

	"veritysec/internal/artifactstream"
	"veritysec/internal/database"

	"go.uber.org/zap"
)

func TestC2TaskCompletionCapturesEnvironmentArtifact(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "c2-artifacts.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	proj, err := db.CreateProject(&database.Project{Name: "C2 capture"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("C2 capture", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	store := artifactstream.New(db, artifactstream.Config{Root: t.TempDir()}, zap.NewNop())
	hooks := SetupC2Hooks(&C2HooksConfig{DB: db, Logger: zap.NewNop(), Artifacts: store})
	task := &database.C2Task{
		ID: "task-1", SessionID: "sess-1", TaskType: "exec", Status: "success",
		ResultText: "nt authority\\system\n", ConversationID: conv.ID,
	}
	hooks.OnTaskCompleted(task, "sess-1")

	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListEnvironmentArtifacts(env.ID, proj.ID, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	a := rows[0]
	if a.ToolName != "c2_task" || a.State != database.EnvironmentArtifactComplete || a.ProjectID != proj.ID {
		t.Fatalf("artifact = %+v", a)
	}
	if a.SizeBytes != int64(len(task.ResultText)) {
		t.Fatalf("size = %d", a.SizeBytes)
	}
}
