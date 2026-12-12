package artifactstream

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"veritysec/internal/database"
	"veritysec/internal/mcp"

	"go.uber.org/zap"
)

func newTestStore(t *testing.T) (*Store, *database.DB) {
	t.Helper()
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "conversations.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return New(db, Config{Root: filepath.Join(dir, "artifacts"), SyncInterval: time.Hour}, zap.NewNop()), db
}

func ctxFor(envID, execID string) context.Context {
	ctx := context.Background()
	ctx = mcp.WithMCPEnvironmentID(ctx, envID)
	ctx = mcp.WithMCPExecutionID(ctx, execID)
	return ctx
}

func TestStreamSurvivesCrashAndRecoversPartial(t *testing.T) {
	store, db := newTestStore(t)
	w := store.NewSink(ctxFor("env-crash", "exec-1"), "nmap").(*Writer)
	if _, err := w.Write([]byte("open ports:\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("22/ssh\n80/http\n")); err != nil {
		t.Fatal(err)
	}
	before, err := db.ListEnvironmentArtifacts("env-crash", "", 10)
	if err != nil || len(before) != 1 {
		t.Fatalf("streaming row: %v rows=%d", err, len(before))
	}
	if before[0].State != database.EnvironmentArtifactStreaming {
		t.Fatalf("state = %q, want streaming", before[0].State)
	}
	w.Abandon()

	recovered, failed, err := store.Recover(context.Background())
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if recovered != 1 || failed != 0 {
		t.Fatalf("recovered=%d failed=%d", recovered, failed)
	}
	rows, err := db.ListEnvironmentArtifacts("env-crash", "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("row after recovery: %v rows=%d", err, len(rows))
	}
	got := rows[0]
	if got.State != database.EnvironmentArtifactPartial {
		t.Fatalf("state = %q, want partial", got.State)
	}
	if got.SizeBytes != int64(len("open ports:\n22/ssh\n80/http\n")) {
		t.Fatalf("size = %d", got.SizeBytes)
	}
	if got.SHA256 == "" || got.StoragePath == "" {
		t.Fatalf("missing hash/path: %+v", got)
	}
	f, err := store.Open(got)
	if err != nil {
		t.Fatalf("open recovered: %v", err)
	}
	defer f.Close()
	data, _ := os.ReadFile(f.Name())
	if string(data) != "open ports:\n22/ssh\n80/http\n" {
		t.Fatalf("content changed: %q", string(data))
	}
	if got.Kind != database.EnvironmentArtifactKindToolOutput || got.Format != "text" {
		t.Fatalf("kind/format = %q/%q, want tool_output/text", got.Kind, got.Format)
	}
}

func TestCompleteStreamKeepsStateAndClassifiesBinary(t *testing.T) {
	store, db := newTestStore(t)
	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	w := store.NewSink(ctxFor("env-shot", "exec-png"), "screenshot").(*Writer)
	if _, err := w.Write(png); err != nil {
		t.Fatal(err)
	}
	w.Finalize(true, "")
	rows, _ := db.ListEnvironmentArtifacts("env-shot", "", 10)
	if len(rows) != 1 || rows[0].State != database.EnvironmentArtifactComplete {
		t.Fatalf("rows = %+v", rows)
	}
	if rows[0].Kind != database.EnvironmentArtifactKindFileCollect || rows[0].Format != "png" || rows[0].ContentType != "image/png" {
		t.Fatalf("kind/format/content = %q/%q/%q", rows[0].Kind, rows[0].Format, rows[0].ContentType)
	}
	f, err := store.Open(rows[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, _ := os.ReadFile(f.Name())
	if string(data) != string(png) {
		t.Fatalf("binary content changed")
	}
}

func TestQuotaTruncatesButKeepsPrefix(t *testing.T) {
	store, db := newTestStore(t)
	store.cfg.MaxBytes = 8
	w := store.NewSink(ctxFor("env-quota", "exec-q"), "sqlmap").(*Writer)
	if _, err := w.Write([]byte("CREATE TABLE users(id int);\n")); err != nil {
		t.Fatal(err)
	}
	w.Finalize(true, "")
	rows, _ := db.ListEnvironmentArtifacts("env-quota", "", 10)
	if len(rows) != 1 {
		t.Fatal("missing row")
	}
	a := rows[0]
	if !a.Truncated || a.State != database.EnvironmentArtifactPartial || a.SizeBytes != 8 {
		t.Fatalf("truncation: %+v", a)
	}
	f, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, _ := os.ReadFile(f.Name())
	if string(data) != "CREATE T" {
		t.Fatalf("content = %q", string(data))
	}
}

func TestIdenticalStreamsShareOneObject(t *testing.T) {
	store, db := newTestStore(t)
	for _, execID := range []string{"exec-a", "exec-b"} {
		w := store.NewSink(ctxFor("env-dedupe", execID), "cat").(*Writer)
		_, _ = w.Write([]byte("same bytes"))
		w.Finalize(true, "")
	}
	rows, _ := db.ListEnvironmentArtifacts("env-dedupe", "", 10)
	if len(rows) != 2 {
		t.Fatalf("rows = %d", len(rows))
	}
	if rows[0].StoragePath != rows[1].StoragePath || rows[0].SHA256 != rows[1].SHA256 {
		t.Fatalf("dedupe failed: %q vs %q", rows[0].StoragePath, rows[1].StoragePath)
	}
	objects, _ := filepath.Glob(filepath.Join(store.Root(), "env-dedupe", objectsDir, "*", "*"))
	if len(objects) != 1 {
		t.Fatalf("objects on disk = %v", objects)
	}
}

func TestRecoverMarksMissingPartFailed(t *testing.T) {
	store, db := newTestStore(t)
	row := &database.EnvironmentArtifact{
		ID: "art-missing", EnvironmentID: "env-missing", ExecutionID: "exec-missing",
		ToolName: "nmap", State: database.EnvironmentArtifactStreaming,
		StoragePath: "env-missing/incoming/art-missing.part",
	}
	if err := db.BeginEnvironmentArtifact(row); err != nil {
		t.Fatal(err)
	}
	recovered, failed, err := store.Recover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if recovered != 0 || failed != 1 {
		t.Fatalf("recovered=%d failed=%d", recovered, failed)
	}
	got, err := db.GetEnvironmentArtifact("env-missing", "art-missing")
	if err != nil {
		t.Fatal(err)
	}
	if got.State != database.EnvironmentArtifactFailed || got.Error == "" {
		t.Fatalf("row = %+v", got)
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		name   string
		head   string
		kind   string
		format string
	}{
		{"json", `{"users":[{"id":1}]}`, database.EnvironmentArtifactKindToolOutput, "json"},
		{"sql", "CREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n", database.EnvironmentArtifactKindDBDump, "sql"},
		{"csv", "id,user,email\n1,ana,a@example.test\n2,bo,b@example.test\n", database.EnvironmentArtifactKindToolOutput, "csv"},
		{"html", "<!DOCTYPE html><html><body>x</body></html>", database.EnvironmentArtifactKindToolOutput, "html"},
		{"xml", "<?xml version=\"1.0\"?><a/>", database.EnvironmentArtifactKindToolOutput, "xml"},
		{"text", "nmap scan report for 10.0.0.5\n", database.EnvironmentArtifactKindToolOutput, "text"},
		{"zip", "PK\x03\x04rest", database.EnvironmentArtifactKindArchive, "zip"},
		{"sqlite", "SQLite format 3\x00rest", database.EnvironmentArtifactKindDBDump, "sqlite"},
	}
	for _, tc := range cases {
		kind, format, _ := Classify([]byte(tc.head))
		if kind != tc.kind || format != tc.format {
			t.Fatalf("%s: kind/format = %q/%q, want %q/%q", tc.name, kind, format, tc.kind, tc.format)
		}
	}
}

func TestSinkRequiresEnvironment(t *testing.T) {
	store, _ := newTestStore(t)
	if got := store.NewSink(context.Background(), "nmap"); got != nil {
		t.Fatalf("expected nil sink without environment, got %T", got)
	}
}

func TestSinkResolvesEnvironmentFromAttachedConversation(t *testing.T) {
	store, db := newTestStore(t)
	proj, err := db.CreateProject(&database.Project{Name: "Stream project"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("Stream conversation", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatal(err)
	}
	ctx := mcp.WithMCPConversationID(context.Background(), conv.ID)
	w, ok := store.NewSink(ctx, "sqlmap").(*Writer)
	if !ok || w == nil {
		t.Fatal("expected a durable sink for a project conversation")
	}
	_, _ = w.Write([]byte("id,user\n1,ana\n"))
	w.Finalize(true, "")
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListEnvironmentArtifacts(env.ID, proj.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ProjectID != proj.ID {
		t.Fatalf("artifact not stamped with project/environment: %+v", rows)
	}
}

func TestIngestFileCreatesTypedArtifact(t *testing.T) {
	store, db := newTestStore(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "dump.sql")
	body := "CREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n"
	if err := tamperWriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.IngestFile(ctxFor("env-file", "exec-file"), "sqlmap", "file: dump.sql", path); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListEnvironmentArtifacts("env-file", "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	a := rows[0]
	if a.Kind != database.EnvironmentArtifactKindDBDump || a.Format != "sql" || a.Sensitivity != database.EnvironmentArtifactSensitivityRestricted || a.State != database.EnvironmentArtifactComplete || a.Title != "file: dump.sql" {
		t.Fatalf("artifact = %+v", a)
	}
	if a.SizeBytes != int64(len(body)) || a.SHA256 == "" {
		t.Fatalf("size/hash = %d/%q", a.SizeBytes, a.SHA256)
	}
}

func TestRecoverLinksObjectRenamedBeforeCompletionRecord(t *testing.T) {
	store, db := newTestStore(t)
	w := store.NewSink(ctxFor("env-rename", "exec-rename"), "sqlmap").(*Writer)
	_, _ = w.Write([]byte("CREATE TABLE t(id int);\n"))
	w.Abandon()
	rows, _ := db.ListEnvironmentArtifacts("env-rename", "", 10)
	if len(rows) != 1 {
		t.Fatal("missing streaming row")
	}
	a := rows[0]
	dirAbs, err := store.abs(a.StoragePath)
	if err != nil {
		t.Fatal(err)
	}
	chunks := listChunkFiles(filepath.Join(dirAbs, chunksDir), Encryption{}, "", "", false, false, 0)
	if len(chunks) != 1 {
		t.Fatalf("chunks = %d", len(chunks))
	}
	sum, err := hashFile(chunks[0].abs)
	if err != nil {
		t.Fatal(err)
	}
	objectRel := objectPath("env-rename", sum)
	objectAbs, err := store.abs(objectRel)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(objectAbs), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(chunks[0].abs, objectAbs); err != nil {
		t.Fatal(err)
	}
	if err := db.StageEnvironmentArtifactObject(a.ID, sum, objectRel, 24); err != nil {
		t.Fatal(err)
	}
	recovered, failed, err := store.Recover(context.Background())
	if err != nil || recovered != 1 || failed != 0 {
		t.Fatalf("recovered=%d failed=%d err=%v", recovered, failed, err)
	}
	got, err := db.GetEnvironmentArtifact("env-rename", a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != database.EnvironmentArtifactPartial || got.StoragePath != objectRel || got.SHA256 != sum {
		t.Fatalf("row = %+v", got)
	}
}
