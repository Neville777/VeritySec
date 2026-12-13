package database

import (
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"
)

func newDurableEvidenceTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "durable.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func insertCompletedExecution(t *testing.T, db *DB, id, conversationID string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, conversation_id, start_time)
		VALUES (?, 'execute-python-script', '{}', 'completed', ?, ?)`, id, conversationID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func insertEnvironmentArtifact(t *testing.T, db *DB, environmentID, conversationID, executionID string) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO environment_artifacts
		(id, environment_id, project_id, conversation_id, execution_id, tool_name, title, kind, state, storage_path, object_path, sha256, size_bytes, created_at, updated_at)
		VALUES (?, ?, '', ?, ?, 'execute-python-script', 'output', 'tool_output', ?, ?, ?, 'abc', 3, ?, ?)`,
		"artifact-"+executionID, environmentID, conversationID, executionID, EnvironmentArtifactComplete,
		environmentID+"/objects/x", environmentID+"/objects/x", time.Now().UTC(), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func TestDurableEvidenceFallsBackToEnvironmentArtifact(t *testing.T) {
	db := newDurableEvidenceTestDB(t)
	conv, err := db.CreateConversation("evidence chat", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.CreateEnvironment("owner", "env", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AttachConversationToEnvironment(conv.ID, env.ID, "owner"); err != nil {
		t.Fatal(err)
	}
	insertCompletedExecution(t, db, "exec-1", conv.ID)

	has, err := db.HasDurableEvidenceForExecution("exec-1")
	if err != nil {
		t.Fatal(err)
	}
	if has {
		t.Fatal("execution without evidence or artifact must not count")
	}

	insertEnvironmentArtifact(t, db, env.ID, conv.ID, "exec-1")
	has, err = db.HasDurableEvidenceForExecution("exec-1")
	if err != nil {
		t.Fatal(err)
	}
	if !has {
		t.Fatal("completed environment artifact must count as durable evidence")
	}
}
