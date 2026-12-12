package artifactstream

import (
	"io"
	"os"
	"time"
)

// contentFile is the common reader interface for both plaintext and encrypted
// artifact storage. Implementations are plainFile (this file) and encryptedFile
// (crypto.go). Content (content.go) composes slices of contentFile into a
// seekable multi-segment stream.
type contentFile interface {
	io.ReaderAt
	io.Closer
	Size() int64
	ModTime() time.Time
	Name() string
}

// plainFile wraps an open *os.File as a read-only contentFile. Used for
// legacy plaintext artifacts and for unencrypted stores.
type plainFile struct {
	f    *os.File
	size int64
	mod  time.Time
	name string
}

func (p *plainFile) ReadAt(b []byte, off int64) (int, error) { return p.f.ReadAt(b, off) }
func (p *plainFile) Close() error                            { return p.f.Close() }
func (p *plainFile) Size() int64                             { return p.size }
func (p *plainFile) ModTime() time.Time                      { return p.mod }
func (p *plainFile) Name() string                            { return p.name }
