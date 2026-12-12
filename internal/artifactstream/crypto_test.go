package artifactstream

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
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
	if err := tamperWriteFile(abs, raw, 0o600); err != nil {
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
	if err := tamperWriteFile(abs, raw, 0o600); err != nil {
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
	raw[len(encryptionMagic)] |= encryptionFlagSealed
	if err := tamperWriteFile(chunkPath, raw, 0o600); err != nil {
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

func TestRangeReadAuthenticatesBeforeReleasingPlaintext(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(11)}, "k1")
	payload := bytes.Repeat([]byte("authenticated-range-"), 5000)
	w := store.NewSink(ctxFor("env-range-auth", "exec-range-auth"), "scan").(*Writer)
	_, _ = w.Write(payload)
	w.Finalize(true, "")
	rows, _ := store.db.ListEnvironmentArtifacts("env-range-auth", "", 10)
	a := rows[0]
	abs := mustAbs(t, store, a.ObjectPath)
	raw, _ := os.ReadFile(abs)
	raw[200] ^= 0xff // ciphertext, well before the requested range
	if err := tamperWriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	content, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := content.ReadAt(buf, 1024)
	_ = content.Close()
	if err == nil {
		t.Fatalf("range read returned %d unauthenticated bytes", n)
	}
}

func TestEncryptedArtifactRejectsPlaintextDowngrade(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(12)}, "k1")
	payload := []byte("this content was encrypted before publication")
	w := store.NewSink(ctxFor("env-downgrade", "exec-downgrade"), "scan").(*Writer)
	_, _ = w.Write(payload)
	w.Finalize(true, "")
	rows, _ := store.db.ListEnvironmentArtifacts("env-downgrade", "", 10)
	a := rows[0]
	if a.Encryption != encryptionScheme {
		t.Fatalf("artifact encryption = %q", a.Encryption)
	}
	abs := mustAbs(t, store, a.ObjectPath)
	if err := tamperWriteFile(abs, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	content, err := store.Open(a)
	if err == nil {
		_ = content.Close()
		t.Fatal("plaintext downgrade was accepted for an encrypted artifact")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("encrypted")) {
		t.Fatalf("downgrade error = %v", err)
	}
}

func TestSealedChunkTamperingIsNotDowngradedDuringRecovery(t *testing.T) {
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "sealed.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := New(db, Config{Root: filepath.Join(dir, "artifacts"), SyncInterval: time.Hour, ChunkBytes: minChunkSize,
		Encryption: Encryption{Keys: map[string][]byte{"k1": testKey(13)}, ActiveKeyID: "k1"}}, zap.NewNop())
	payload := bytes.Repeat([]byte("sealed-tamper-"), 12000) // > 1 chunk of 64 KiB
	w := store.NewSink(ctxFor("env-sealed", "exec-sealed"), "scan").(*Writer)
	_, _ = w.Write(payload)
	rows, _ := store.db.ListEnvironmentArtifacts("env-sealed", "", 10)
	w.Abandon()
	chunks, _ := db.ListEnvironmentArtifactChunks(rows[0].ID)
	if len(chunks) == 0 {
		t.Fatal("no sealed chunk")
	}
	abs := mustAbs(t, store, chunks[0].StorageKey)
	raw, _ := os.ReadFile(abs)
	raw[100] ^= 0xff
	if err := tamperWriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, failed, err := store.Recover(context.Background())
	if err != nil || recovered != 0 || failed != 1 {
		t.Fatalf("recovered=%d failed=%d err=%v", recovered, failed, err)
	}
	rows, _ = store.db.ListEnvironmentArtifacts("env-sealed", "", 10)
	if rows[0].State != database.EnvironmentArtifactFailed {
		t.Fatalf("tampered sealed chunk was accepted as %s", rows[0].State)
	}
}

func TestArtifactSubkeysAreDerivedAndNoncesUnique(t *testing.T) {
	enc, mac, err := deriveArtifactKeys(testKey(20))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(enc, mac) || bytes.Equal(enc, testKey(20)) || bytes.Equal(mac, testKey(20)) {
		t.Fatal("content and MAC keys are not independently derived")
	}
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(21)}, "k1")
	seen := map[string]bool{}
	for i := 0; i < 4; i++ {
		w := store.NewSink(ctxFor("env-nonce", "exec-nonce-"+string(rune('a'+i))), "scan").(*Writer)
		_, _ = w.Write([]byte("nonce"))
		rows, _ := store.db.ListEnvironmentArtifacts("env-nonce", "", 10)
		abs := mustAbs(t, store, rows[0].StoragePath)
		entries, _ := os.ReadDir(filepath.Join(abs, chunksDir))
		raw, _ := os.ReadFile(filepath.Join(abs, chunksDir, entries[0].Name()))
		info, err := inspectEncryptionReader(bytesFile(t, raw), int64(len(raw)))
		if err != nil {
			t.Fatal(err)
		}
		iv := string(info.iv)
		if seen[iv] {
			t.Fatal("reused CTR nonce under one key")
		}
		seen[iv] = true
		w.Abandon()
	}
}

func bytesFile(t *testing.T, raw []byte) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "inspect-*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestEncryptedArtifactRejectsMissingTrailerDowngrade(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(14)}, "k1")
	w := store.NewSink(ctxFor("env-truncate", "exec-truncate"), "scan").(*Writer)
	_, _ = w.Write(bytes.Repeat([]byte("y"), 5000))
	w.Finalize(true, "")
	rows, _ := store.db.ListEnvironmentArtifacts("env-truncate", "", 10)
	a := rows[0]
	abs := mustAbs(t, store, a.ObjectPath)
	raw, _ := os.ReadFile(abs)
	raw = raw[:len(raw)-int(encryptionTagLen)]
	raw[len(encryptionMagic)] &^= encryptionFlagSealed
	if err := tamperWriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if content, err := store.Open(a); err == nil {
		_ = content.Close()
		t.Fatal("header + trailer removal was accepted")
	}
}

func TestTamperedHeaderIsRejected(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(15)}, "k1")
	w := store.NewSink(ctxFor("env-header", "exec-header"), "scan").(*Writer)
	_, _ = w.Write([]byte("header integrity"))
	w.Finalize(true, "")
	rows, _ := store.db.ListEnvironmentArtifacts("env-header", "", 10)
	a := rows[0]
	abs := mustAbs(t, store, a.ObjectPath)
	raw, _ := os.ReadFile(abs)
	raw[len(encryptionMagic)+1] ^= 0xff // key id length
	if err := tamperWriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if content, err := store.Open(a); err == nil {
		_ = content.Close()
		t.Fatal("tampered header was accepted")
	}
}

func TestLegacyPlaintextArtifactStillOpens(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(16)}, "k1")
	rel := "legacy/legacy.txt"
	abs := mustAbs(t, store, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		t.Fatal(err)
	}
	payload := []byte("plaintext legacy content")
	if err := tamperWriteFile(abs, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	content, err := store.Open(&database.EnvironmentArtifact{StoragePath: filepath.ToSlash(rel), State: database.EnvironmentArtifactComplete})
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(content)
	_ = content.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("legacy read err=%v got=%q", err, got)
	}
}

// encryptedChunkStore builds an encrypted store that retains sealed chunk files
// with a small chunk size, so multi-chunk boundaries are reachable in tests.
func encryptedChunkStore(t *testing.T, key byte) *Store {
	t.Helper()
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "chunks.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return New(db, Config{
		Root: filepath.Join(dir, "artifacts"), SyncInterval: time.Hour,
		ChunkBytes: minChunkSize, RetainChunks: true,
		Encryption: Encryption{Keys: map[string][]byte{"k1": testKey(key)}, ActiveKeyID: "k1"},
	}, zap.NewNop())
}

func encryptionHeaderLen() int {
	return len(encryptionMagic) + 1 + 1 + len("k1") + encryptionIVLen
}

func finalizeEncryptedArtifact(t *testing.T, store *Store, env, exec string, payload []byte) *database.EnvironmentArtifact {
	t.Helper()
	w := store.NewSink(ctxFor(env, exec), "scan").(*Writer)
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	w.Finalize(true, "")
	rows, err := store.db.ListEnvironmentArtifacts(env, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	return rows[0]
}

// A.1 Ciphertext modified inside the requested range must not be released.
func TestRangeReadRejectsTamperedBytesInsideRequestedRange(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(22)}, "k1")
	payload := bytes.Repeat([]byte("inside-range-"), 4000)
	a := finalizeEncryptedArtifact(t, store, "env-inside", "exec-inside", payload)
	abs := mustAbs(t, store, a.ObjectPath)
	raw, _ := os.ReadFile(abs)
	raw[encryptionHeaderLen()+1024+10] ^= 0xff // inside [1024, 1024+len(buf))
	if err := tamperWriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	content, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_, rerr := content.ReadAt(buf, 1024)
	_ = content.Close()
	if rerr == nil {
		t.Fatal("range read returned bytes from a tampered block")
	}
}

// A.2 Nonce tamper: the header is authenticated, so reads must fail.
func TestNonceTamperIsRejected(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(23)}, "k1")
	payload := bytes.Repeat([]byte("nonce-guard-"), 3000)
	a := finalizeEncryptedArtifact(t, store, "env-nonce2", "exec-nonce2", payload)
	abs := mustAbs(t, store, a.ObjectPath)
	raw, _ := os.ReadFile(abs)
	raw[encryptionHeaderLen()-1] ^= 0xff // last IV byte
	if err := tamperWriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	content, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	_, rerr := io.ReadAll(content)
	_ = content.Close()
	if rerr == nil || !strings.Contains(rerr.Error(), "authentication") {
		t.Fatalf("nonce tamper read err=%v", rerr)
	}
}

// A.3 Truncated finalized object: the sealed flag stays set but the trailer is
// gone. No path may serve plaintext or a shortened silent variant.
func TestTruncatedFinalizedObjectIsRejected(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(24)}, "k1")
	payload := bytes.Repeat([]byte("truncate-"), 3000)
	a := finalizeEncryptedArtifact(t, store, "env-trunc", "exec-trunc", payload)
	abs := mustAbs(t, store, a.ObjectPath)
	raw, _ := os.ReadFile(abs)
	raw = raw[:len(raw)-40]
	if err := tamperWriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	content, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	got, rerr := io.ReadAll(content)
	_ = content.Close()
	if rerr == nil {
		t.Fatalf("truncated object served %d bytes without authentication", len(got))
	}
	_, sha, _, verr := store.Verify(a)
	if verr == nil && sha == a.SHA256 {
		t.Fatal("verify accepted a truncated encrypted object")
	}
}

// B.4 Corrupted sealed flag: clearing the seal bit with the trailer present
// must not downgrade the artifact to an untagged or plaintext interpretation.
func TestClearedSealedFlagIsNotDowngraded(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(25)}, "k1")
	payload := bytes.Repeat([]byte("flag-clear-"), 3000)
	a := finalizeEncryptedArtifact(t, store, "env-flagclr", "exec-flagclr", payload)
	abs := mustAbs(t, store, a.ObjectPath)
	raw, _ := os.ReadFile(abs)
	raw[len(encryptionMagic)] &^= encryptionFlagSealed
	if err := tamperWriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	content, err := store.Open(a)
	if err == nil {
		got, rerr := io.ReadAll(content)
		_ = content.Close()
		if rerr == nil {
			t.Fatalf("cleared seal served %d bytes", len(got))
		}
		if bytes.Contains(got, payload[:32]) {
			t.Fatal("unauthenticated plaintext prefix was released")
		}
	}
}

// A.4 Range spanning retained chunk boundaries serves plaintext, and a tampered
// later chunk breaks the whole read instead of serving a silent prefix.
func TestRetainedChunkRangeSpansBoundariesAndTamperedChunkBreaksRead(t *testing.T) {
	store := encryptedChunkStore(t, 30)
	payload := bytes.Repeat([]byte("multi-"), (minChunkSize*3)/6+1000)
	w := store.NewSink(ctxFor("env-multi", "exec-multi"), "scan").(*Writer)
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	rows, _ := store.db.ListEnvironmentArtifacts("env-multi", "", 10)
	a := rows[0]
	w.Abandon() // keep the streaming artifact served from retained chunks

	content, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	got, rerr := io.ReadAll(content)
	_ = content.Close()
	if rerr != nil || !bytes.Equal(got, payload) {
		t.Fatalf("full read err=%v len=%d", rerr, len(got))
	}
	content, err = store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 48)
	off := int64(minChunkSize - 16)
	if _, rerr := content.ReadAt(buf, off); rerr != nil && rerr != io.EOF {
		t.Fatal(rerr)
	}
	_ = content.Close()
	if !bytes.Equal(buf, payload[off:off+48]) {
		t.Fatal("boundary-spanning range read returned wrong bytes")
	}

	chunkDir := filepath.Join(mustAbs(t, store, filepath.ToSlash(filepath.Join(safeSegment(a.EnvironmentID), incomingDir, a.ID))), chunksDir)
	second := filepath.Join(chunkDir, "00000001.part")
	raw, rerr := os.ReadFile(second)
	if rerr != nil {
		t.Fatal(rerr)
	}
	raw[len(raw)-1] ^= 0xff // trailer MAC byte of chunk 1
	if err := tamperWriteFile(second, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, oerr := store.Open(a); oerr == nil {
		t.Fatal("tampered retained chunk was accepted for serving")
	}
}

// C. Boundary: crash after the trailer fsync but before the chunk row is
// persisted. A MAC-valid chunk is adopted; a tampered one is quarantined and
// only the verified prefix is consolidated.
func TestRecoveryAdoptsVerifiedTaggedChunkWithoutRow(t *testing.T) {
	store := encryptedChunkStore(t, 31)
	payload := bytes.Repeat([]byte("rowless-"), (minChunkSize*3)/8+700)
	w := store.NewSink(ctxFor("env-rowless", "exec-rowless"), "scan").(*Writer)
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	rows, _ := store.db.ListEnvironmentArtifacts("env-rowless", "", 10)
	artifactID := rows[0].ID
	chunks, _ := store.db.ListEnvironmentArtifactChunks(artifactID)
	if len(chunks) < 2 {
		t.Fatalf("sealed chunks=%d", len(chunks))
	}
	w.Abandon()
	if _, err := store.db.Exec(`DELETE FROM environment_artifact_chunks WHERE artifact_id=? AND sequence>=1`, artifactID); err != nil {
		t.Fatal(err)
	}

	recovered, failed, err := store.Recover(context.Background())
	if err != nil || recovered != 1 || failed != 0 {
		t.Fatalf("recovered=%d failed=%d err=%v", recovered, failed, err)
	}
	rows, _ = store.db.ListEnvironmentArtifacts("env-rowless", "", 10)
	content, oerr := store.Open(rows[0])
	if oerr != nil {
		t.Fatal(oerr)
	}
	got, _ := io.ReadAll(content)
	_ = content.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("adopted chunk changed content: %d vs %d bytes", len(got), len(payload))
	}
}

func TestRecoveryQuarantinesTamperedTaggedChunkWithoutRow(t *testing.T) {
	store := encryptedChunkStore(t, 32)
	payload := bytes.Repeat([]byte("rowbad-"), (minChunkSize*3)/7+700)
	w := store.NewSink(ctxFor("env-rowbad", "exec-rowbad"), "scan").(*Writer)
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	rows, _ := store.db.ListEnvironmentArtifacts("env-rowbad", "", 10)
	artifactID := rows[0].ID
	dirAbs := mustAbs(t, store, rows[0].StoragePath)
	w.Abandon()
	second := filepath.Join(dirAbs, chunksDir, "00000001.part")
	raw, rerr := os.ReadFile(second)
	if rerr != nil {
		t.Fatal(rerr)
	}
	raw[len(raw)-2] ^= 0xff // inside the trailer MAC of the unrecorded sealed chunk
	if err := tamperWriteFile(second, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Exec(`DELETE FROM environment_artifact_chunks WHERE artifact_id=? AND sequence>=1`, artifactID); err != nil {
		t.Fatal(err)
	}

	recovered, failed, err := store.Recover(context.Background())
	if err != nil || recovered != 1 || failed != 0 {
		t.Fatalf("recovered=%d failed=%d err=%v", recovered, failed, err)
	}
	rows, _ = store.db.ListEnvironmentArtifacts("env-rowbad", "", 10)
	if rows[0].State != database.EnvironmentArtifactPartial {
		t.Fatalf("state=%s", rows[0].State)
	}
	content, oerr := store.Open(rows[0])
	if oerr != nil {
		t.Fatal(oerr)
	}
	got, _ := io.ReadAll(content)
	_ = content.Close()
	if !bytes.Equal(got, payload[:minChunkSize]) {
		t.Fatalf("recovered %d bytes, want only the verified first chunk", len(got))
	}
}

// Invariant: no artifact-derived observation may come from content that failed
// the integrity verification required by its storage format (encrypted path).
func TestProcessingTamperedEncryptedArtifactYieldsNoObservations(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(26)}, "k1")
	w := store.NewSink(ctxFor("env-proc-enc", "exec-proc-enc"), "pg_dump").(*Writer)
	if _, err := w.Write([]byte(schemaDump)); err != nil {
		t.Fatal(err)
	}
	w.Finalize(true, "")
	rows, _ := store.db.ListEnvironmentArtifacts("env-proc-enc", "", 10)
	a := rows[0]
	abs := mustAbs(t, store, a.ObjectPath)
	raw, _ := os.ReadFile(abs)
	raw[encryptionHeaderLen()+50] ^= 0xff
	if err := tamperWriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	processed, failed, err := store.ProcessPending(context.Background(), 10)
	if err != nil || processed != 0 || failed != 1 {
		t.Fatalf("processed=%d failed=%d err=%v", processed, failed, err)
	}
	runs, _ := store.db.ListEnvironmentArtifactProcessing(a.ID)
	if len(runs) != 1 || runs[0].Status != database.EnvironmentArtifactProcessingFailed {
		t.Fatalf("run=%+v", runs)
	}
	if obs, _ := store.db.ListEnvironmentObservations("env-proc-enc", database.ObservationFilter{}); len(obs) != 0 {
		t.Fatalf("observations derived from tampered encrypted bytes: %d", len(obs))
	}
}
