package artifactstream

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"veritysec/internal/database"

	"go.uber.org/zap"
)

func testKey(b byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = b + byte(i)
	}
	return key
}

func newEncryptedTestStore(t *testing.T, keys map[string][]byte, active string) *Store {
	t.Helper()
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "crypto.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return New(db, Config{
		Root: filepath.Join(dir, "artifacts"), SyncInterval: time.Hour,
		Encryption: Encryption{Keys: keys, ActiveKeyID: active},
	}, zap.NewNop())
}

func TestEncryptionAtRestRoundTripAndRangeReads(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(1)}, "k1")
	payload := bytes.Repeat([]byte("SECRET-PLAINTEXT-1234-"), 8000)
	w := store.NewSink(ctxFor("env-crypto", "exec-crypto"), "pg_dump").(*Writer)
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	w.Finalize(true, "")
	rows, err := store.db.ListEnvironmentArtifacts("env-crypto", "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	a := rows[0]
	if a.ObjectPath == "" {
		t.Fatalf("artifact state=%s", a.State)
	}
	raw, err := os.ReadFile(mustAbs(t, store, a.ObjectPath))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("SECRET-PLAINTEXT")) {
		t.Fatal("object is stored as plaintext")
	}
	if !bytes.HasPrefix(raw, []byte(encryptionMagic)) {
		t.Fatalf("object has no encryption header: %q", raw[:4])
	}

	content, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(content)
	if err != nil {
		t.Fatalf("read decrypted object: %v", err)
	}
	_ = content.Close()
	if !bytes.Equal(got, payload) {
		t.Fatal("decrypted object differs from plaintext")
	}
	content, err = store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 30)
	n, err := content.ReadAt(buf, 1000)
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if n != 30 || !bytes.Equal(buf, payload[1000:1030]) {
		t.Fatalf("range read = %q", buf[:n])
	}
	_ = content.Close()

	content, _, size, err := store.Verify(a)
	if content != nil {
		_ = content.Close()
	}
	if err != nil || size != int64(len(payload)) {
		t.Fatalf("verify size=%d err=%v", size, err)
	}
}

func TestEncryptionDetectsTampering(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(9)}, "k1")
	payload := bytes.Repeat([]byte("tamper-me-"), 4000)
	w := store.NewSink(ctxFor("env-tamper", "exec-tamper"), "scan").(*Writer)
	_, _ = w.Write(payload)
	w.Finalize(true, "")
	rows, _ := store.db.ListEnvironmentArtifacts("env-tamper", "", 10)
	a := rows[0]
	abs := mustAbs(t, store, a.ObjectPath)
	raw, _ := os.ReadFile(abs)
	raw[len(raw)-60] ^= 0xff
	if err := os.WriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	content, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(content)
	_ = content.Close()
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("authentication")) {
		t.Fatalf("tampering was not detected: %v", err)
	}
}

func TestEncryptedChunksSurviveRecovery(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(3)}, "k1")
	payload := bytes.Repeat([]byte("crash-safe-"), 5000)
	w := store.NewSink(ctxFor("env-crypto-crash", "exec-crash-key"), "scan").(*Writer)
	_, _ = w.Write(payload)
	before, _ := store.db.ListEnvironmentArtifacts("env-crypto-crash", "", 10)
	chunkDir := filepath.Join(mustAbs(t, store, before[0].StoragePath), chunksDir)
	entries, _ := os.ReadDir(chunkDir)
	if len(entries) == 0 {
		t.Fatal("no chunks written")
	}
	raw, _ := os.ReadFile(filepath.Join(chunkDir, entries[0].Name()))
	if bytes.Contains(raw, []byte("crash-safe-")) {
		t.Fatal("chunk is stored as plaintext")
	}
	w.Abandon()
	recovered, failed, err := store.Recover(context.Background())
	if err != nil || recovered != 1 || failed != 0 {
		t.Fatalf("recovered=%d failed=%d err=%v", recovered, failed, err)
	}
	rows, _ := store.db.ListEnvironmentArtifacts("env-crypto-crash", "", 10)
	a := rows[0]
	if a.State != database.EnvironmentArtifactPartial {
		t.Fatalf("state = %s", a.State)
	}
	content, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(content)
	_ = content.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("recovered plaintext mismatch: err=%v len=%d", err, len(got))
	}
}

func TestEncryptionKeyRotationKeepsOldArtifactsReadable(t *testing.T) {
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "rotate.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	root := filepath.Join(dir, "artifacts")
	oldStore := New(db, Config{Root: root, SyncInterval: time.Hour, Encryption: Encryption{Keys: map[string][]byte{"v1": testKey(4)}, ActiveKeyID: "v1"}}, zap.NewNop())
	payload := []byte("written under v1")
	w := oldStore.NewSink(ctxFor("env-rotate", "exec-v1"), "scan").(*Writer)
	_, _ = w.Write(payload)
	w.Finalize(true, "")
	rows, _ := db.ListEnvironmentArtifacts("env-rotate", "", 10)
	a := rows[0]

	rotated := New(db, Config{Root: root, SyncInterval: time.Hour, Encryption: Encryption{Keys: map[string][]byte{"v1": testKey(4), "v2": testKey(5)}, ActiveKeyID: "v2"}}, zap.NewNop())
	content, err := rotated.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(content)
	_ = content.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("old key read: err=%v got=%q", err, got)
	}

	missing := New(db, Config{Root: root, SyncInterval: time.Hour, Encryption: Encryption{Keys: map[string][]byte{"v2": testKey(5)}, ActiveKeyID: "v2"}}, zap.NewNop())
	if _, err := missing.Open(a); err == nil {
		t.Fatal("an artifact without its key should not open")
	}
}

func mustAbs(t *testing.T, store *Store, rel string) string {
	t.Helper()
	abs, err := store.abs(rel)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func TestEncryptionDetectsTrailerTampering(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(7)}, "k1")
	w := store.NewSink(ctxFor("env-trailer", "exec-trailer"), "scan").(*Writer)
	_, _ = w.Write(bytes.Repeat([]byte("x"), 4000))
	w.Finalize(true, "")
	rows, _ := store.db.ListEnvironmentArtifacts("env-trailer", "", 10)
	abs := mustAbs(t, store, rows[0].ObjectPath)
	raw, _ := os.ReadFile(abs)
	raw[len(raw)-int(encryptionTagLen)] ^= 0xff
	if err := os.WriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	content, err := store.Open(rows[0])
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(content)
	_ = content.Close()
	if err == nil {
		t.Fatal("trailer tampering was not detected")
	}
}

func TestRecoveryFallsBackWhenSealedFlagHasNoTrailer(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(8)}, "k1")
	payload := bytes.Repeat([]byte("flag-without-trailer-"), 4000)
	w := store.NewSink(ctxFor("env-flag", "exec-flag"), "scan").(*Writer)
	_, _ = w.Write(payload)
	rows, _ := store.db.ListEnvironmentArtifacts("env-flag", "", 10)
	w.Abandon()
	chunkDir := filepath.Join(mustAbs(t, store, rows[0].StoragePath), chunksDir)
	entries, _ := os.ReadDir(chunkDir)
	if len(entries) == 0 {
		t.Fatal("no chunk")
	}
	chunkPath := filepath.Join(chunkDir, entries[0].Name())
	raw, _ := os.ReadFile(chunkPath)
	raw[len(encryptionMagic)] = encryptionFlagSealed
	if err := os.WriteFile(chunkPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, failed, err := store.Recover(context.Background())
	if err != nil || recovered != 1 || failed != 0 {
		t.Fatalf("recovered=%d failed=%d err=%v", recovered, failed, err)
	}
	rows, _ = store.db.ListEnvironmentArtifacts("env-flag", "", 10)
	content, err := store.Open(rows[0])
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(content)
	_ = content.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("fallback read err=%v len=%d want=%d", err, len(got), len(payload))
	}
}
