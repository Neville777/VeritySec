package artifactstream

import (
	"bytes"
	"os"
	"sync"
	"testing"
)

func openTamperedHandle(t *testing.T, seed byte, id string) (content interface {
	ReadAt([]byte, int64) (int, error)
	Close() error
}, want []byte) {
	t.Helper()
	store := newEncryptedTestStore(t, map[string][]byte{"k1": testKey(seed)}, "k1")
	payload := bytes.Repeat([]byte("retry-guard-"), 4000)
	a := finalizeEncryptedArtifact(t, store, "env-"+id, "exec-"+id, payload)
	abs := mustAbs(t, store, a.ObjectPath)
	raw, _ := os.ReadFile(abs)
	raw[encryptionHeaderLen()+5000] ^= 0xff // far from the range we read below
	if err := tamperWriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := store.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	return c, payload
}

// Once authentication has failed for a handle, every later ReadAt on it must keep failing.
// A retry must not release (tampered) plaintext just because the first attempt already ran.
func TestFailedVerificationIsStickyAcrossReads(t *testing.T) {
	c, _ := openTamperedHandle(t, 41, "sticky")
	defer c.Close()
	buf := make([]byte, 64)
	if _, err := c.ReadAt(buf, 0); err == nil {
		t.Fatal("first read of a tampered artifact succeeded")
	}
	for i := 0; i < 3; i++ {
		n, err := c.ReadAt(buf, 0)
		if err == nil {
			t.Fatalf("retry %d returned %d plaintext bytes from a tampered artifact", i+1, n)
		}
	}
}

// ReadAt may be called concurrently. No call may return plaintext while verification is still
// running or after it has failed.
func TestConcurrentReadsNeverReleaseTamperedPlaintext(t *testing.T) {
	c, _ := openTamperedHandle(t, 42, "conc")
	defer c.Close()
	var wg sync.WaitGroup
	leaks := make(chan int, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64)
			if n, err := c.ReadAt(buf, 0); err == nil {
				leaks <- n
			}
		}()
	}
	wg.Wait()
	close(leaks)
	for n := range leaks {
		t.Fatalf("a concurrent read released %d plaintext bytes from a tampered artifact", n)
	}
}
