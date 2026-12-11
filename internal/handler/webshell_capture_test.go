package handler

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"veritysec/internal/artifactstream"
	"veritysec/internal/database"

	"go.uber.org/zap"
)

func TestWebshellCaptureOutputStampsConnectionProject(t *testing.T) {
	f := newEnvAuthFixture(t)
	proj, err := f.db.CreateProject(&database.Project{Name: "Webshell capture"})
	if err != nil {
		t.Fatal(err)
	}
	conn := &database.WebShellConnection{ID: "ws-capture", ProjectID: proj.ID, URL: "http://target.test/shell.php", Type: "php"}
	if err := f.db.CreateWebshellConnection(conn); err != nil {
		t.Fatal(err)
	}
	store := artifactstream.New(f.db, artifactstream.Config{Root: t.TempDir()}, zap.NewNop())
	h := NewWebShellHandler(zap.NewNop(), f.db)
	h.SetArtifactStore(store)

	h.CaptureOutput(context.Background(), conn.ID, "webshell_exec", "webshell: exec ws-capture", "uid=0(root) gid=0(root)\n")

	envID := f.db.EnvironmentIDForProject(proj.ID)
	rows, err := f.db.ListEnvironmentArtifacts(envID, proj.ID, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	a := rows[0]
	if a.ToolName != "webshell_exec" || a.ProjectID != proj.ID || a.State != database.EnvironmentArtifactComplete {
		t.Fatalf("artifact = %+v", a)
	}
	content, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	defer content.Close()
	if err := func() error {
		buf := make([]byte, a.SizeBytes)
		_, err := content.ReadAt(buf, 0)
		if !bytes.Equal(buf, []byte("uid=0(root) gid=0(root)\n")) {
			return os.ErrInvalid
		}
		return err
	}(); err != nil {
		t.Fatalf("content mismatch: %v", err)
	}
	if _, err := os.Stat(filepath.Join(store.Root(), envID)); err != nil {
		t.Fatalf("artifact root missing environment: %v", err)
	}
}
