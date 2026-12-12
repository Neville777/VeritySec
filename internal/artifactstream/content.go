package artifactstream

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

// Content serves an artifact as one readable stream whether it is a finalized
// object or a set of live chunks, decrypting at rest content transparently.
type Content struct {
	files   []contentFile
	offsets []int64
	sizes   []int64
	size    int64
	pos     int64
	mod     time.Time
	name    string

	// Expected digest and size of a finalized artifact, from its database row.
	expectSHA  string
	expectSize int64
	hasExpect  bool

	authMu   sync.Mutex
	authDone bool
	authErr  error
}

func newFileContent(f contentFile) *Content {
	return &Content{files: []contentFile{f}, offsets: []int64{0}, sizes: []int64{f.Size()}, size: f.Size(), mod: f.ModTime(), name: f.Name()}
}

func (c *Content) Name() string       { return c.name }
func (c *Content) Size() int64        { return c.size }
func (c *Content) ModTime() time.Time { return c.mod }
func (c *Content) Close() error {
	var first error
	for _, f := range c.files {
		if err := f.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (c *Content) indexAt(off int64) int {
	idx := sort.Search(len(c.offsets), func(i int) bool {
		return c.offsets[i]+c.sizes[i] > off
	})
	if idx >= len(c.offsets) {
		return len(c.offsets) - 1
	}
	return idx
}

// gate refuses every read of a finalized artifact until its digest and size have
// been checked against the database row (once; the result is cached).
func (c *Content) gate() error {
	if !c.hasExpect {
		return nil
	}
	return c.Authenticate()
}

type rawContent struct{ c *Content }

func (r rawContent) ReadAt(p []byte, off int64) (int, error) { return r.c.readAt(p, off) }

func (c *Content) Read(p []byte) (int, error) {
	if err := c.gate(); err != nil {
		return 0, err
	}
	if c.pos >= c.size {
		return 0, io.EOF
	}
	idx := c.indexAt(c.pos)
	n, err := c.files[idx].ReadAt(p, c.pos-c.offsets[idx])
	c.pos += int64(n)
	if c.pos < c.size {
		// Crossing a segment boundary is not end of stream.
		if errors.Is(err, io.EOF) {
			err = nil
		}
		if n == 0 && err == nil {
			err = io.EOF
		}
		return n, err
	}
	if n == 0 {
		return 0, io.EOF
	}
	return n, err
}

func (c *Content) ReadAt(p []byte, off int64) (int, error) {
	if err := c.gate(); err != nil {
		return 0, err
	}
	return c.readAt(p, off)
}

func (c *Content) readAt(p []byte, off int64) (int, error) {
	if off >= c.size {
		return 0, io.EOF
	}
	total := 0
	for total < len(p) && off < c.size {
		idx := c.indexAt(off)
		n, err := c.files[idx].ReadAt(p[total:], off-c.offsets[idx])
		total += n
		off += int64(n)
		if err != nil && !errors.Is(err, io.EOF) {
			return total, err
		}
		// A per-file EOF only marks a segment boundary here; the artifact
		// continues in the next file until p is filled or the content ends.
		if n == 0 && err == nil {
			break
		}
	}
	if total == 0 {
		return 0, io.EOF
	}
	if total < len(p) {
		return total, io.EOF
	}
	return total, nil
}

func (c *Content) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
		c.pos = offset
	case io.SeekCurrent:
		c.pos += offset
	case io.SeekEnd:
		c.pos = c.size + offset
	default:
		return 0, errors.New("artifactstream: invalid seek origin")
	}
	if c.pos < 0 {
		c.pos = 0
	}
	if c.pos > c.size {
		c.pos = c.size
	}
	return c.pos, nil
}

// Authenticate reads the whole content once, which forces every file's MAC, and
// for a finalized artifact compares the plaintext SHA-256 and size with the
// database row. The outcome (including failure) is cached and shared by every
// caller, and the read position is restored. Callers must invoke it before
// releasing any bytes of a finalized artifact.
func (c *Content) Authenticate() error {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	if c.authDone {
		return c.authErr
	}
	c.authDone = true
	c.authErr = c.authenticateLocked()
	return c.authErr
}

func (c *Content) authenticateLocked() error {
	if !c.hasExpect {
		// Streaming content has no recorded digest; a probe still forces MACs.
		if c.size == 0 {
			return nil
		}
		for i, f := range c.files {
			if c.sizes[i] == 0 {
				continue
			}
			if _, err := f.ReadAt(make([]byte, 1), 0); err != nil && !errors.Is(err, io.EOF) {
				return err
			}
		}
		return nil
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(rawContent{c}, 0, c.size))
	if err != nil {
		return err
	}
	if n != c.expectSize || c.size != c.expectSize {
		return fmt.Errorf("artifact size %d does not match the recorded size %d", n, c.expectSize)
	}
	if hex.EncodeToString(h.Sum(nil)) != c.expectSHA {
		return errors.New("artifact content does not match the recorded digest")
	}
	return nil
}
