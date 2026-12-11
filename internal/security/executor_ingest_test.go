package security

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"veritysec/internal/config"

	"go.uber.org/zap"
)

func TestIngestWorkDirCapturesRegularFilesOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "dump", "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dump", "users.csv"), []byte("id,user\n1,ana\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dump", "nested", "db.sqlite"), []byte("SQLite format 3\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "empty.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	var titles []string
	e := NewExecutor(&config.SecurityConfig{}, nil, zap.NewNop())
	e.SetArtifactIngester(func(ctx context.Context, toolName, title, path string) error {
		titles = append(titles, toolName+":"+title)
		return nil
	})
	e.ingestWorkDir(context.Background(), "sqlmap", dir)
	sort.Strings(titles)
	want := []string{"sqlmap:file: dump/nested/db.sqlite", "sqlmap:file: dump/users.csv"}
	if len(titles) != len(want) || titles[0] != want[0] || titles[1] != want[1] {
		t.Fatalf("ingested = %v, want %v", titles, want)
	}
}
