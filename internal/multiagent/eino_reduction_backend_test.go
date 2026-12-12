package multiagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudwego/eino/adk/filesystem"
)

type recordingWriter struct{ writes map[string]string }

func (r *recordingWriter) Write(_ context.Context, req *filesystem.WriteRequest) error {
	r.writes[req.FilePath] = req.Content
	return os.WriteFile(req.FilePath, []byte(req.Content), 0o600)
}

func clearPointer(path string) string {
	return "<persisted-output>Tool result saved to: " + path + "\nUse read_file to view</persisted-output>"
}

// The exact failure: a first clear stores the real nmap output, a second clear of the already
// cleared message offloads the pointer to the same path.
func TestPointerSafeBackendKeepsRealOutputOnSecondClear(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clear", "chatcmpl-tool-abc")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	rec := &recordingWriter{writes: map[string]string{}}
	b := newPointerSafeBackend(rec, nil)

	real := "22/tcp open ssh OpenSSH 8.9\n80/tcp open http nginx 1.24\n"
	if err := b.Write(context.Background(), &filesystem.WriteRequest{FilePath: path, Content: real}); err != nil {
		t.Fatal(err)
	}
	// Second clear pass writes the pointer back over the same file.
	if err := b.Write(context.Background(), &filesystem.WriteRequest{FilePath: path, Content: clearPointer(path)}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != real {
		t.Fatalf("real output was overwritten by a pointer: %q", got)
	}
}

func TestPointerSafeBackendSkipsSelfReferencingPointer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clear", "id1")
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	rec := &recordingWriter{writes: map[string]string{}}
	b := newPointerSafeBackend(rec, nil)
	if err := b.Write(context.Background(), &filesystem.WriteRequest{FilePath: path, Content: clearPointer(path)}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a pointer targeting its own file must not be written")
	}
}

// A pointer-of-pointer to a different, real file is still allowed on a fresh path: the
// read_file resolver follows it to the content.
func TestPointerSafeBackendAllowsPointerToOtherFileOnFreshPath(t *testing.T) {
	dir := t.TempDir()
	trunc := filepath.Join(dir, "trunc", "id2")
	clear := filepath.Join(dir, "clear", "id2")
	_ = os.MkdirAll(filepath.Dir(clear), 0o755)
	rec := &recordingWriter{writes: map[string]string{}}
	b := newPointerSafeBackend(rec, nil)
	if err := b.Write(context.Background(), &filesystem.WriteRequest{FilePath: clear, Content: clearPointer(trunc)}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(clear); err != nil {
		t.Fatalf("pointer to another file on a fresh path should be written: %v", err)
	}
}

func TestPointerSafeBackendPassesNormalContentThrough(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x")
	rec := &recordingWriter{writes: map[string]string{}}
	b := newPointerSafeBackend(rec, nil)
	_ = b.Write(context.Background(), &filesystem.WriteRequest{FilePath: path, Content: "old"})
	_ = b.Write(context.Background(), &filesystem.WriteRequest{FilePath: path, Content: "new real content"})
	got, _ := os.ReadFile(path)
	if string(got) != "new real content" {
		t.Fatalf("non-pointer writes must pass through, got %q", got)
	}
}
