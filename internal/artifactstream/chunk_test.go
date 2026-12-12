package artifactstream

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"veritysec/internal/database"
	"veritysec/internal/mcp"

	"go.uber.org/zap"
)

func newStoreWithConfig(t *testing.T, mutate func(*Config)) (*Store, *database.DB) {
	t.Helper()
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "conversations.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	cfg := Config{Root: filepath.Join(dir, "artifacts"), SyncInterval: time.Hour}
	if mutate != nil {
		mutate(&cfg)
	}
	return New(db, cfg, zap.NewNop()), db
}

func readContent(t *testing.T, store *Store, a *database.EnvironmentArtifact) []byte {
	t.Helper()
	c, err := store.Open(a)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer c.Close()
	data, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return data
}

func TestCaptureIsChunkedAndFullyDurable(t *testing.T) {
	store, db := newStoreWithConfig(t, func(c *Config) { c.ChunkBytes = minChunkSize })
	w := store.NewSink(ctxFor("env-chunk", "exec-chunk"), "pg_dump").(*Writer)
	body := bytes.Repeat([]byte("abcdef0123456789"), (minChunkSize*3)/16+1)
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	w.Finalize(true, "")

	rows, err := db.ListEnvironmentArtifacts("env-chunk", "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	a := rows[0]
	if a.State != database.EnvironmentArtifactComplete {
		t.Fatalf("state = %q", a.State)
	}
	if a.ReceivedBytes != int64(len(body)) || a.DurableBytes != int64(len(body)) || a.SizeBytes != int64(len(body)) {
		t.Fatalf("counters received=%d durable=%d size=%d want %d", a.ReceivedBytes, a.DurableBytes, a.SizeBytes, len(body))
	}
	chunks, err := db.ListEnvironmentArtifactChunks(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) < 3 {
		t.Fatalf("chunks = %d, want at least 3", len(chunks))
	}
	var offset int64
	for i, ch := range chunks {
		if ch.Sequence != i || ch.Offset != offset {
			t.Fatalf("chunk %d seq=%d offset=%d", i, ch.Sequence, ch.Offset)
		}
		offset += ch.SizeBytes
		if ch.ConsolidatedAt == nil {
			t.Fatalf("chunk %d was not consolidated", i)
		}
	}
	if offset != int64(len(body)) {
		t.Fatalf("chunk bytes = %d", offset)
	}
	if got := readContent(t, store, a); !bytes.Equal(got, body) {
		t.Fatalf("content mismatch: %d vs %d bytes", len(got), len(body))
	}
}

func TestRetainChunksKeepsSegments(t *testing.T) {
	store, db := newStoreWithConfig(t, func(c *Config) { c.ChunkBytes = minChunkSize; c.RetainChunks = true })
	w := store.NewSink(ctxFor("env-retain", "exec-retain"), "dump").(*Writer)
	_, _ = w.Write(bytes.Repeat([]byte("x"), minChunkSize+100))
	w.Finalize(true, "")
	rows, _ := db.ListEnvironmentArtifacts("env-retain", "", 10)
	chunks, _ := db.ListEnvironmentArtifactChunks(rows[0].ID)
	if len(chunks) != 2 {
		t.Fatalf("chunks = %d", len(chunks))
	}
	for _, ch := range chunks {
		abs, err := store.abs(ch.StorageKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(abs); err != nil {
			t.Fatalf("retained chunk missing: %v", err)
		}
	}
}

func TestRecoveryKeepsUnsealedTrailingBytes(t *testing.T) {
	store, db := newStoreWithConfig(t, func(c *Config) { c.ChunkBytes = minChunkSize })
	w := store.NewSink(ctxFor("env-tail", "exec-tail"), "nmap").(*Writer)
	sealed := bytes.Repeat([]byte("A"), minChunkSize)
	if _, err := w.Write(sealed); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	sealedCount := len(w.sealed)
	w.mu.Unlock()
	if sealedCount != 1 {
		t.Fatalf("sealed = %d", sealedCount)
	}
	tail := []byte("tail-after-last-seal")
	_, _ = w.Write(tail)
	w.Abandon()

	if recovered, failed, err := store.Recover(context.Background()); err != nil || recovered != 1 || failed != 0 {
		t.Fatalf("recovered=%d failed=%d err=%v", recovered, failed, err)
	}
	rows, _ := db.ListEnvironmentArtifacts("env-tail", "", 10)
	got := rows[0]
	if got.State != database.EnvironmentArtifactPartial {
		t.Fatalf("state = %q", got.State)
	}
	data := readContent(t, store, got)
	if !bytes.Equal(data, append(append([]byte(nil), sealed...), tail...)) {
		t.Fatalf("recovered %d bytes, want %d", len(data), len(sealed)+len(tail))
	}
}

func TestRecoveryTrustsOnlyVerifiedSealedChunks(t *testing.T) {
	store, db := newStoreWithConfig(t, func(c *Config) { c.ChunkBytes = minChunkSize; c.RetainChunks = true })
	w := store.NewSink(ctxFor("env-corrupt", "exec-corrupt"), "dump").(*Writer)
	for i := 0; i < 3; i++ {
		if _, err := w.Write(bytes.Repeat([]byte{byte('a' + i)}, minChunkSize)); err != nil {
			t.Fatal(err)
		}
	}
	w.Abandon()
	rows, _ := db.ListEnvironmentArtifacts("env-corrupt", "", 10)
	a := rows[0]
	chunks, _ := db.ListEnvironmentArtifactChunks(a.ID)
	if len(chunks) != 3 {
		t.Fatalf("chunks = %d", len(chunks))
	}
	mid, _ := store.abs(chunks[1].StorageKey)
	f, err := tamperOpenFile(mid, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteAt([]byte("ZZ"), 0)
	_ = f.Close()

	if recovered, failed, err := store.Recover(context.Background()); err != nil || recovered != 1 || failed != 0 {
		t.Fatalf("recovered=%d failed=%d err=%v", recovered, failed, err)
	}
	got, _ := db.GetEnvironmentArtifact("env-corrupt", a.ID)
	if got.State != database.EnvironmentArtifactPartial {
		t.Fatalf("state = %q", got.State)
	}
	data := readContent(t, store, got)
	if !bytes.Equal(data, bytes.Repeat([]byte("a"), minChunkSize)) {
		t.Fatalf("recovered %d bytes, want the first verified chunk only", len(data))
	}
}

func TestConcurrentStreamsDoNotShareSegments(t *testing.T) {
	store, db := newStoreWithConfig(t, func(c *Config) { c.ChunkBytes = minChunkSize })
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			w := store.NewSink(ctxFor("env-concurrent", "exec-"+string(rune('a'+n))), "tool").(*Writer)
			for j := 0; j < 40; j++ {
				_, _ = w.Write(bytes.Repeat([]byte{byte('0' + n)}, 4096))
			}
			w.Finalize(true, "")
		}(i)
	}
	wg.Wait()
	rows, err := db.ListEnvironmentArtifacts("env-concurrent", "", 10)
	if err != nil || len(rows) != 4 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	for _, a := range rows {
		if a.State != database.EnvironmentArtifactComplete || a.SizeBytes != 4096*40 {
			t.Fatalf("artifact %s state=%s size=%d", a.ID, a.State, a.SizeBytes)
		}
		data := readContent(t, store, a)
		if len(data) != 4096*40 || bytes.Count(data, data[:1]) != len(data) {
			t.Fatalf("artifact %s content mixed streams", a.ID)
		}
	}
}

func TestVerifyDetectsChangedContent(t *testing.T) {
	store, db := newStoreWithConfig(t, nil)
	w := store.NewSink(ctxFor("env-verify", "exec-verify"), "tool").(*Writer)
	_, _ = w.Write([]byte("CREATE TABLE t(id int);\n"))
	w.Finalize(true, "")
	rows, _ := db.ListEnvironmentArtifacts("env-verify", "", 10)
	a := rows[0]
	content, sha, size, err := store.Verify(a)
	if err != nil || content == nil {
		t.Fatalf("verify: %v", err)
	}
	_ = content.Close()
	if sha != a.SHA256 || size != a.SizeBytes {
		t.Fatalf("sha/size = %s/%d", sha, size)
	}
	objAbs, _ := store.abs(a.StoragePath)
	f, err := tamperOpenFile(objAbs, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("tampered")
	_ = f.Close()
	content, sha, size, err = store.Verify(a)
	if content != nil {
		_ = content.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	if sha == a.SHA256 || size == a.SizeBytes {
		t.Fatalf("tampering was not detected: sha=%s size=%d", sha, size)
	}
}

func TestStreamingArtifactServesChunksInOrder(t *testing.T) {
	store, db := newStoreWithConfig(t, func(c *Config) { c.ChunkBytes = minChunkSize })
	w := store.NewSink(ctxFor("env-live", "exec-live"), "tail").(*Writer)
	body := bytes.Repeat([]byte("live"), 40000)
	_, _ = w.Write(body)
	// Still streaming: no finalize.
	rows, _ := db.ListEnvironmentArtifacts("env-live", "", 10)
	if rows[0].State != database.EnvironmentArtifactStreaming {
		t.Fatalf("state = %q", rows[0].State)
	}
	if got := readContent(t, store, rows[0]); !bytes.Equal(got, body) {
		t.Fatalf("streaming content = %d bytes", len(got))
	}
	w.Finalize(true, "")
}

func TestSensitivitySeparateFromKindAndFormat(t *testing.T) {
	cases := []struct {
		head   string
		tool   string
		kind   string
		format string
		sens   string
	}{
		{"-----BEGIN OPENSSH PRIVATE KEY-----\n", "cat", "credential_dump", "text", "secret"},
		{"root:$6$abc$def:18000:0:99999:7:::\n", "shadow", "credential_dump", "text", "secret"},
		{"SQLite format 3\x00rest", "sqlite3", "db_dump", "sqlite", "restricted"},
		{"PK\x03\x04rest", "curl", "archive", "zip", "sensitive"},
		{"nmap scan report for 10.0.0.1\n", "nmap", "tool_output", "text", "internal"},
	}
	for _, tc := range cases {
		kind, format, _ := ClassifyArtifact([]byte(tc.head), tc.tool, "")
		sens := sensitivityFor(kind, format, "", []byte(tc.head))
		if kind != tc.kind || format != tc.format || sens != tc.sens {
			t.Fatalf("%q: got %q/%q/%q want %q/%q/%q", tc.tool, kind, format, sens, tc.kind, tc.format, tc.sens)
		}
	}
}

func TestProcessingExtractsSchemaWithoutRawRecords(t *testing.T) {
	store, db := newStoreWithConfig(t, nil)
	w := store.NewSink(ctxFor("env-proc", "exec-proc"), "mysqldump").(*Writer)
	_, _ = w.Write([]byte("CREATE TABLE users (id int, password varchar(255));\nINSERT INTO users VALUES (1,'hunter2');\nCREATE TABLE orders (id int);\n"))
	w.Finalize(true, "")

	processed, failed, err := store.ProcessPending(context.Background(), 10)
	if err != nil || processed != 1 || failed != 0 {
		t.Fatalf("processed=%d failed=%d err=%v", processed, failed, err)
	}
	rows, _ := db.ListEnvironmentArtifacts("env-proc", "", 10)
	a := rows[0]
	runs, err := db.ListEnvironmentArtifactProcessing(a.ID)
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs=%d err=%v", len(runs), err)
	}
	if runs[0].Status != database.EnvironmentArtifactProcessingDone {
		t.Fatalf("status = %q error=%q", runs[0].Status, runs[0].Error)
	}
	if !strings.Contains(runs[0].Result, `"db_table"`) || !strings.Contains(runs[0].Result, `"users"`) {
		t.Fatalf("result = %s", runs[0].Result)
	}
	if strings.Contains(runs[0].Result, "hunter2") {
		t.Fatalf("raw record leaked into derived facts: %s", runs[0].Result)
	}
	if a.State != database.EnvironmentArtifactComplete || a.SHA256 == "" {
		t.Fatalf("artifact changed by processing: %+v", a)
	}
}

func TestInterruptedProcessingIsRetriedAfterRestart(t *testing.T) {
	store, db := newStoreWithConfig(t, nil)
	w := store.NewSink(ctxFor("env-retry", "exec-retry"), "sqlmap").(*Writer)
	_, _ = w.Write([]byte(`{"targets":["a","b"],"scanned":2}`))
	w.Finalize(true, "")
	claim, err := db.ClaimPendingEnvironmentArtifactProcessing(10)
	if err != nil || len(claim) != 1 {
		t.Fatalf("claim=%d err=%v", len(claim), err)
	}
	if _, err := db.ResetRunningEnvironmentArtifactProcessing(); err != nil {
		t.Fatal(err)
	}
	reopened := New(db, store.cfg, zap.NewNop())
	processed, failed, err := reopened.ProcessPending(context.Background(), 10)
	if err != nil || processed != 1 || failed != 0 {
		t.Fatalf("processed=%d failed=%d err=%v", processed, failed, err)
	}
	rows, _ := db.ListEnvironmentArtifacts("env-retry", "", 10)
	runs, _ := db.ListEnvironmentArtifactProcessing(rows[0].ID)
	if len(runs) != 1 || runs[0].Status != database.EnvironmentArtifactProcessingDone || runs[0].Attempt < 2 {
		t.Fatalf("run = %+v", runs)
	}
}

func TestProcessingFailureLeavesArtifactReadable(t *testing.T) {
	store, db := newStoreWithConfig(t, func(c *Config) { c.ProcessMaxBytes = 4 })
	w := store.NewSink(ctxFor("env-badjson", "exec-badjson"), "api").(*Writer)
	body := []byte(`{"a":1}`)
	_, _ = w.Write(body)
	w.Finalize(true, "")
	processed, failed, err := store.ProcessPending(context.Background(), 10)
	if err != nil || processed != 1 || failed != 0 {
		t.Fatalf("processed=%d failed=%d err=%v", processed, failed, err)
	}
	rows, _ := db.ListEnvironmentArtifacts("env-badjson", "", 10)
	if got := readContent(t, store, rows[0]); !bytes.Equal(got, body) {
		t.Fatalf("artifact bytes changed by parsing")
	}
}

func TestCaptureBytesResolvesEnvironmentFromProject(t *testing.T) {
	store, db := newTestStore(t)
	proj, err := db.CreateProject(&database.Project{Name: "Capture project"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := mcp.WithMCPProjectID(context.Background(), proj.ID)
	if err := store.CaptureBytes(ctx, "webshell_exec", "webshell: exec", []byte("uid=0(root) gid=0(root)\n")); err != nil {
		t.Fatal(err)
	}
	envID := db.EnvironmentIDForProject(proj.ID)
	if envID == "" {
		t.Fatal("project environment was not resolved")
	}
	rows, err := db.ListEnvironmentArtifacts(envID, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	a := rows[0]
	if a.State != database.EnvironmentArtifactComplete || a.EnvironmentID != envID || a.ProjectID != proj.ID || a.ToolName != "webshell_exec" {
		t.Fatalf("artifact = %+v", a)
	}
	if got := readContent(t, store, a); !bytes.Equal(got, []byte("uid=0(root) gid=0(root)\n")) {
		t.Fatalf("content = %q", got)
	}
}

func TestCaptureBytesWithoutScopeWritesNothing(t *testing.T) {
	store, db := newTestStore(t)
	if err := store.CaptureBytes(context.Background(), "mcp:tool", "external mcp: tool", []byte("result")); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListEnvironmentArtifacts("", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("unscoped capture wrote %d rows", len(rows))
	}
}
