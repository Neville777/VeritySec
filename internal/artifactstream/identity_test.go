package artifactstream

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"veritysec/internal/database"

	"go.uber.org/zap"
)

func readAllContent(c *Content) ([]byte, error) {
	if err := c.Authenticate(); err != nil {
		return nil, err
	}
	_, _ = c.Seek(0, io.SeekStart)
	return io.ReadAll(c)
}

// mustFailClosed asserts that opening and reading the artifact never yields bytes.
func mustFailClosed(t *testing.T, store *Store, a *database.EnvironmentArtifact, what string) {
	t.Helper()
	c, err := store.Open(a)
	if err != nil {
		return
	}
	defer c.Close()
	data, err := readAllContent(c)
	if err == nil {
		t.Fatalf("%s: read succeeded with %d bytes", what, len(data))
	}
	// Also the raw (non-Authenticate) path must not release bytes.
	_, _ = c.Seek(0, io.SeekStart)
	if raw, rerr := io.ReadAll(c); rerr == nil && len(raw) > 0 {
		t.Fatalf("%s: unauthenticated read released %d bytes", what, len(raw))
	}
}

func copyOver(t *testing.T, src, dst string) {
	t.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dst, 0o600)
	if err := os.WriteFile(dst, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFinalizedObjectIsReadOnlyAndRoundTrips(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(60)}, "k1")
	payload := bytes.Repeat([]byte("immutable-"), 3000)
	a := finalizeEncryptedArtifact(t, store, "env-ro", "exec-ro", payload)
	if a.Encryption != encryptionScheme {
		t.Fatalf("scheme=%q", a.Encryption)
	}
	st, err := os.Stat(mustAbs(t, store, a.ObjectPath))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o400 {
		t.Fatalf("object mode=%o want 0400", st.Mode().Perm())
	}
	c, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got, err := readAllContent(c)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("round trip failed err=%v len=%d", err, len(got))
	}
}

func TestCopiedObjectAcrossArtifactsAndEnvironmentsIsRejected(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(61)}, "k1")
	a := finalizeEncryptedArtifact(t, store, "env-a", "exec-a", bytes.Repeat([]byte("alpha-"), 2000))
	b := finalizeEncryptedArtifact(t, store, "env-b", "exec-b", bytes.Repeat([]byte("bravo-"), 2000))
	// Same environment, different content.
	a2 := finalizeEncryptedArtifact(t, store, "env-a2", "exec-a2", bytes.Repeat([]byte("alpha-"), 2000))
	other := store.NewSink(ctxFor("env-a2", "exec-a2b"), "scan").(*Writer)
	_, _ = other.Write(bytes.Repeat([]byte("charlie-"), 2000))
	other.Finalize(true, "")
	rows, _ := store.db.ListEnvironmentArtifacts("env-a2", "", 10)
	var c2 *database.EnvironmentArtifact
	for _, r := range rows {
		if r.ID != a2.ID {
			c2 = r
		}
	}
	if c2 == nil {
		t.Fatal("second artifact missing")
	}

	// Cross-environment copy: A's valid sealed object over B's object path.
	copyOver(t, mustAbs(t, store, a.ObjectPath), mustAbs(t, store, b.ObjectPath))
	mustFailClosed(t, store, b, "A copied over B (different environments)")

	// Same environment, different content.
	copyOver(t, mustAbs(t, store, a2.ObjectPath), mustAbs(t, store, c2.ObjectPath))
	mustFailClosed(t, store, c2, "A copied over B (same environment)")
}

func TestRowTamperingIsRejected(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(62)}, "k1")
	a := finalizeEncryptedArtifact(t, store, "env-r1", "exec-r1", bytes.Repeat([]byte("row-one-"), 2000))
	b := finalizeEncryptedArtifact(t, store, "env-r2", "exec-r2", bytes.Repeat([]byte("row-two-"), 2000))

	// Untouched rows still work.
	for _, r := range []*database.EnvironmentArtifact{a, b} {
		c, err := store.Open(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readAllContent(c); err != nil {
			t.Fatalf("clean read: %v", err)
		}
		_ = c.Close()
	}

	t.Run("environment association changed", func(t *testing.T) {
		moved := *a
		moved.EnvironmentID = "env-r2"
		mustFailClosed(t, store, &moved, "row moved to another environment")
	})
	t.Run("row points at another artifact's object", func(t *testing.T) {
		bent := *b
		bent.ObjectPath, bent.StoragePath = a.ObjectPath, a.StoragePath
		mustFailClosed(t, store, &bent, "B row pointing at A's object")
	})
	t.Run("row digest and object swapped between artifacts", func(t *testing.T) {
		bent := *b
		bent.ObjectPath, bent.StoragePath, bent.SHA256 = a.ObjectPath, a.StoragePath, a.SHA256
		mustFailClosed(t, store, &bent, "env B row carrying A's object and digest")
	})
	t.Run("expected digest altered", func(t *testing.T) {
		bad := *a
		bad.SHA256 = hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32))
		mustFailClosed(t, store, &bad, "tampered expected digest")
	})
	t.Run("expected size altered", func(t *testing.T) {
		bad := *a
		bad.SizeBytes++
		mustFailClosed(t, store, &bad, "tampered expected size")
	})
	t.Run("digest cleared", func(t *testing.T) {
		bad := *a
		bad.SHA256 = ""
		mustFailClosed(t, store, &bad, "cleared digest on a bound object")
	})
}

func TestChunkSwapAcrossArtifactsAndPositionsIsRejected(t *testing.T) {
	dir := t.TempDir()
	db, err := database.NewDB(filepath.Join(dir, "c.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := New(db, Config{Root: filepath.Join(dir, "a"), SyncInterval: time.Hour, ChunkBytes: 64 << 10,
		Encryption: Encryption{Keys: map[string][]byte{"k1": testKey(63)}, ActiveKeyID: "k1"}}, zap.NewNop())
	mk := func(env, exec string, fill byte) *database.EnvironmentArtifact {
		w := store.NewSink(ctxFor(env, exec), "scan").(*Writer)
		_, _ = w.Write(bytes.Repeat([]byte{fill}, 3*(64<<10)+100))
		w.Abandon() // leave it streaming with sealed chunks on disk
		row, err := db.GetEnvironmentArtifactByID(w.artifactID)
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	a := mk("env-c", "ex-1", 'a')
	b := mk("env-c", "ex-2", 'b')
	chunk := func(r *database.EnvironmentArtifact, n string) string {
		return filepath.Join(store.Root(), r.EnvironmentID, "incoming", r.ID, "chunks", n)
	}
	for _, r := range []*database.EnvironmentArtifact{a, b} {
		c, err := store.Open(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readAllContent(c); err != nil {
			t.Fatalf("clean streaming read: %v", err)
		}
		_ = c.Close()
	}
	copyOver(t, chunk(a, "00000000.part"), chunk(b, "00000000.part"))
	mustFailClosed(t, store, b, "chunk of artifact A inside artifact B")
	// Reorder within one artifact: chunk 1 placed at position 0.
	copyOver(t, chunk(a, "00000001.part"), chunk(a, "00000000.part"))
	mustFailClosed(t, store, a, "chunk reordered within its own artifact")
}

// An already-open handle must keep returning the bytes that were authenticated,
// even if the path is replaced; an in-place edit must be refused, never served.
func TestReplacementAfterVerificationDoesNotReleaseUnauthenticatedBytes(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(64)}, "k1")
	payload := bytes.Repeat([]byte("authentic-"), 5000)
	a := finalizeEncryptedArtifact(t, store, "env-toctou", "exec-toctou", payload)
	b := finalizeEncryptedArtifact(t, store, "env-toctou-b", "exec-toctou-b", bytes.Repeat([]byte("forged!-"), 5000))
	abs := mustAbs(t, store, a.ObjectPath)

	c, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Authenticate(); err != nil {
		t.Fatal(err)
	}
	// Whole-file replacement (rename over the path) after verification.
	forged := mustAbs(t, store, b.ObjectPath)
	tmp := abs + ".swap"
	raw, _ := os.ReadFile(forged)
	if err := os.WriteFile(tmp, raw, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, abs); err != nil {
		t.Fatal(err)
	}
	// The retained handle may keep serving the authenticated inode or refuse
	// (unlinking changes the inode's ctime); it must never serve the forgery.
	_, _ = c.Seek(0, io.SeekStart)
	got, err := io.ReadAll(c)
	if err == nil && !bytes.Equal(got, payload) {
		t.Fatal("retained handle released bytes other than the authenticated content")
	}
	if bytes.Contains(got, []byte("forged!-")) {
		t.Fatal("forged replacement bytes were released")
	}
	// A fresh open of the replaced path is rejected.
	mustFailClosed(t, store, a, "replacement visible to a new open")
}

func TestInPlaceEditAfterVerificationIsDetectedUnderConcurrency(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(65)}, "k1")
	payload := bytes.Repeat([]byte("stable-bytes-"), 8000)
	a := finalizeEncryptedArtifact(t, store, "env-inplace", "exec-inplace", payload)
	abs := mustAbs(t, store, a.ObjectPath)
	c, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Authenticate(); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	var mu sync.Mutex
	leaked := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			buf := make([]byte, 512)
			for off := int64(0); off < int64(len(payload))-512; off += 997 {
				n, err := c.ReadAt(buf, off)
				if err == nil && n > 0 && !bytes.Equal(buf[:n], payload[off:off+int64(n)]) {
					mu.Lock()
					leaked++
					mu.Unlock()
				}
			}
		}()
	}
	close(start)
	// Attacker with the owner's uid: chmod, then flip ciphertext bytes in place.
	_ = os.Chmod(abs, 0o600)
	f, err := os.OpenFile(abs, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteAt([]byte{0xff, 0xee, 0xdd}, int64(encryptionHeaderLen()+100))
	_ = f.Close()
	wg.Wait()
	if leaked != 0 {
		t.Fatalf("%d reads released bytes that differ from the authenticated content", leaked)
	}
	buf := make([]byte, 64)
	if _, err := c.ReadAt(buf, 50); err == nil {
		t.Fatal("read after in-place modification succeeded")
	}
	if !bytes.Equal(buf, make([]byte, len(buf))) {
		t.Fatal("buffer was not cleared on refusal")
	}
}

func writeLegacyV1Object(t *testing.T, path string, master []byte, keyID string, payload []byte) {
	t.Helper()
	iv := make([]byte, encryptionIVLen)
	_, _ = rand.Read(iv)
	header, err := encryptionHeader(keyID, iv)
	if err != nil {
		t.Fatal(err)
	}
	header[len(encryptionMagic)] = encryptionFlagDerived | encryptionFlagSealed // exactly what the previous format wrote
	encKey, macKey, err := deriveArtifactKeys(master)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(encKey)
	ct := make([]byte, len(payload))
	cipher.NewCTR(block, iv).XORKeyStream(ct, payload)
	mac := hmac.New(sha256.New, macKey)
	mac.Write(header)
	mac.Write(ct)
	out := append(append(append([]byte(nil), header...), ct...), append([]byte(encryptionTrailer), mac.Sum(nil)...)...)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyFormatObjectStillOpensButCannotSatisfyBoundRow(t *testing.T) {
	master := testKey(66)
	store := newEncryptedTestStore(t, map[string][]byte{"k1": master}, "k1")
	payload := bytes.Repeat([]byte("legacy-artifact-"), 1500)
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	rel := filepath.ToSlash(filepath.Join("env-legacy", "objects", "enc", digest[:2], digest))
	writeLegacyV1Object(t, mustAbs(t, store, rel), master, "k1", payload)
	row := &database.EnvironmentArtifact{
		ID: "legacy-1", EnvironmentID: "env-legacy", State: database.EnvironmentArtifactComplete,
		StoragePath: rel, ObjectPath: rel, SHA256: digest, SizeBytes: int64(len(payload)),
		Encryption: encryptionSchemeLegacy,
	}
	c, err := store.Open(row)
	if err != nil {
		t.Fatalf("legacy artifact must remain readable: %v", err)
	}
	got, err := readAllContent(c)
	_ = c.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("legacy read err=%v equal=%v", err, bytes.Equal(got, payload))
	}
	// The digest check applies to legacy rows too.
	bad := *row
	bad.SHA256 = hex.EncodeToString(bytes.Repeat([]byte{1}, 32))
	mustFailClosed(t, store, &bad, "legacy artifact with a wrong recorded digest")
	// Downgrade: a row recorded under the bound scheme refuses a legacy file.
	down := *row
	down.Encryption = encryptionScheme
	mustFailClosed(t, store, &down, "legacy file presented for an identity-bound row")
}

func TestBoundFileRequiresCallerIdentity(t *testing.T) {
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(67)}, "k1")
	a := finalizeEncryptedArtifact(t, store, "env-id", "exec-id", bytes.Repeat([]byte("needs-id-"), 1000))
	if _, err := openEncryptionFileReaderMode(mustAbs(t, store, a.ObjectPath), store.enc, openOptions{}); err == nil {
		t.Fatal("identity-bound file opened without an expected identity")
	}
}
