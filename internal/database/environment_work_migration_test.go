package database

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func copyIfExists(t *testing.T, src, dst string) bool {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		return false
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	return true
}

func countRows(t *testing.T, db *DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// Opening a copy of the real installation must add work memory without
// touching existing ownership, and reopening must be idempotent.
func TestWorkMemoryMigrationOnRealDatabaseCopy(t *testing.T) {
	source := filepath.Join("..", "..", "data", "conversations.db")
	path := filepath.Join(t.TempDir(), "conversations.db")
	if !copyIfExists(t, source, path) {
		t.Skip("data/conversations.db is not available")
	}

	db, err := NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	before := map[string]int{
		"environments":  countRows(t, db, "environments"),
		"conversations": countRows(t, db, "conversations"),
		"project_facts": countRows(t, db, "project_facts"),
		"evidence":      countRows(t, db, "evidence"),
	}
	if got := countRows(t, db, "environment_work_items"); got != 0 {
		t.Fatalf("new work tables must start empty, got %d rows", got)
	}

	var envID string
	if err := db.QueryRow(`SELECT id FROM environments LIMIT 1`).Scan(&envID); err != nil {
		t.Skip("copy has no environments")
	}
	objective, err := db.CreateEnvironmentObjective(envID, CreateObjectiveInput{Title: "migration acceptance"}, "migration")
	if err != nil {
		t.Fatalf("create objective on migrated database: %v", err)
	}
	item, err := db.CreateEnvironmentWorkItem(envID, CreateWorkItemInput{Title: "verify migration", ObjectiveID: objective.ID}, "migration", "")
	if err != nil {
		t.Fatalf("create work item on migrated database: %v", err)
	}
	_ = item
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db.Close()
	for table, want := range before {
		if got := countRows(t, db, table); got != want {
			t.Fatalf("%s rows changed across migration: got %d want %d", table, got, want)
		}
	}
	if got := countRows(t, db, "environment_objectives"); got != 1 {
		t.Fatalf("objective did not survive restart: %d", got)
	}
	items, err := db.ListEnvironmentWorkItems(envID, WorkItemFilter{IncludeClosed: true}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Title != "verify migration" {
		t.Fatalf("work item did not survive restart: %+v", items)
	}
}
