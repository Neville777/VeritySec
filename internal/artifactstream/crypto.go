package artifactstream

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	encryptionMagic       = "VSA1"
	encryptionTrailer     = "VSA1END!"
	encryptionFlagSealed  = 1
	encryptionFlagDerived = 2
	// encryptionFlagBound marks format v2: subkeys are derived per artifact and
	// the MAC additionally covers the artifact identity as associated data.
	encryptionFlagBound  = 4
	encryptionKnownFlags = encryptionFlagSealed | encryptionFlagDerived | encryptionFlagBound
	encryptionIVLen      = aes.BlockSize
	encryptionTagLen     = len(encryptionTrailer) + sha256.Size
	encryptionHeaderMin  = len(encryptionMagic) + 1 + 1 + encryptionIVLen
	maxKeyIDLen          = 64
)

// Encryption is the artifact keyring. New files use ActiveKeyID; files written
// under any key in Keys remain readable, which makes rotation non-destructive.
// Keys must be 32 bytes (AES-256). An empty keyring leaves artifacts plaintext
// and legacy files readable.
type Encryption struct {
	Keys        map[string][]byte
	ActiveKeyID string
}

// Enabled reports whether new artifacts will be encrypted.
func (e Encryption) Enabled() bool {
	return len(e.Keys) > 0 && strings.TrimSpace(e.ActiveKeyID) != ""
}

func (e Encryption) normalized() (Encryption, error) {
	out := Encryption{Keys: map[string][]byte{}, ActiveKeyID: strings.TrimSpace(e.ActiveKeyID)}
	for id, key := range e.Keys {
		id = strings.TrimSpace(id)
		if id == "" || len(id) > maxKeyIDLen {
			return Encryption{}, fmt.Errorf("artifact encryption key id %q must be 1-%d bytes", id, maxKeyIDLen)
		}
		if len(key) != 32 {
			return Encryption{}, fmt.Errorf("artifact encryption key %q must be 32 bytes", id)
		}
		dup := append([]byte(nil), key...)
		out.Keys[id] = dup
	}
	if len(out.Keys) == 0 {
		return Encryption{}, nil
	}
	if out.ActiveKeyID == "" {
		if len(out.Keys) != 1 {
			return Encryption{}, errors.New("artifact encryption has multiple keys but no active key id")
		}
		for id := range out.Keys {
			out.ActiveKeyID = id
		}
	}
	if _, ok := out.Keys[out.ActiveKeyID]; !ok {
		return Encryption{}, fmt.Errorf("active artifact encryption key %q is not in the keyring", out.ActiveKeyID)
	}
	return out, nil
}

func (e Encryption) active() (string, []byte, bool) {
	if !e.Enabled() {
		return "", nil, false
	}
	key, ok := e.Keys[e.ActiveKeyID]
	if !ok {
		return "", nil, false
	}
	return e.ActiveKeyID, key, true
}

func (e Encryption) lookup(id string) ([]byte, bool) {
	key, ok := e.Keys[strings.TrimSpace(id)]
	return key, ok
}

func deriveArtifactKeys(master []byte) (encKey, macKey []byte, err error) {
	encKey = make([]byte, 32)
	macKey = make([]byte, 32)
	if _, err = io.ReadFull(hkdf.New(sha256.New, master, nil, []byte("veritysec artifact content key v1")), encKey); err != nil {
		return nil, nil, err
	}
	if _, err = io.ReadFull(hkdf.New(sha256.New, master, nil, []byte("veritysec artifact mac key v1")), macKey); err != nil {
		return nil, nil, err
	}
	return encKey, macKey, nil
}

// Identity scopes. A chunk belongs to exactly one artifact; a finalized object
// is content-addressed (environment + plaintext SHA-256) and shared by every
// artifact in that environment with identical content.
const (
	identityScopeChunk  = "chunk"
	identityScopeObject = "object"
)

// artifactIdentity names what a sealed file is allowed to be. scope,
// environmentID and artifactID select the HKDF subkeys; the full identity
// (adding digest and part) is MAC'd as associated data.
type artifactIdentity struct {
	scope         string
	environmentID string
	artifactID    string
	digest        string // plaintext SHA-256 (objects)
	part          int    // chunk sequence (chunks)
}

func (id artifactIdentity) isZero() bool { return id.scope == "" || id.environmentID == "" }

func lengthPrefixed(fields ...string) []byte {
	var out []byte
	for _, f := range fields {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(f)))
		out = append(out, n[:]...)
		out = append(out, f...)
	}
	return out
}

func (id artifactIdentity) salt() []byte {
	return lengthPrefixed("veritysec artifact salt v2", id.scope, id.environmentID, id.artifactID)
}

// associatedData is appended to the MAC input after the ciphertext, followed by
// its own length, so no (ciphertext, identity) pair can alias another.
func (id artifactIdentity) associatedData() []byte {
	ad := lengthPrefixed("veritysec artifact ad v2", id.scope, id.environmentID, id.artifactID, id.digest, strconv.Itoa(id.part))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(ad)))
	return append(ad, n[:]...)
}

func chunkIdentity(envID, artifactID string, seq int) artifactIdentity {
	return artifactIdentity{scope: identityScopeChunk, environmentID: envID, artifactID: artifactID, part: seq}
}

func objectIdentity(envID, digest string) artifactIdentity {
	return artifactIdentity{scope: identityScopeObject, environmentID: envID, digest: digest}
}

func deriveBoundKeys(master []byte, id artifactIdentity) (encKey, macKey []byte, err error) {
	if id.isZero() {
		return nil, nil, errors.New("artifact identity is required to open an identity-bound file")
	}
	encKey = make([]byte, 32)
	macKey = make([]byte, 32)
	if _, err = io.ReadFull(hkdf.New(sha256.New, master, id.salt(), []byte("veritysec artifact content key v2")), encKey); err != nil {
		return nil, nil, err
	}
	if _, err = io.ReadFull(hkdf.New(sha256.New, master, id.salt(), []byte("veritysec artifact mac key v2")), macKey); err != nil {
		return nil, nil, err
	}
	return encKey, macKey, nil
}

func encryptionHeader(keyID string, iv []byte) ([]byte, error) {
	if len(keyID) == 0 || len(keyID) > maxKeyIDLen {
		return nil, fmt.Errorf("artifact encryption key id length %d is invalid", len(keyID))
	}
	if len(iv) != encryptionIVLen {
		return nil, errors.New("artifact encryption iv has the wrong length")
	}
	header := make([]byte, 0, len(encryptionMagic)+1+1+len(keyID)+len(iv))
	header = append(header, encryptionMagic...)
	header = append(header, encryptionFlagDerived|encryptionFlagBound) // bit 0 seals, bit 1 derives subkeys, bit 2 binds identity
	header = append(header, byte(len(keyID)))
	header = append(header, keyID...)
	header = append(header, iv...)
	return header, nil
}

type encryptionInfo struct {
	encrypted  bool
	header     []byte
	keyID      string
	iv         []byte
	plainSize  int64
	storedSize int64
	tagged     bool
	flags      byte
}

func inspectEncryptionFile(abs string) (*encryptionInfo, error) {
	f, err := os.Open(abs)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("artifact %s is not a regular file", filepath.Base(abs))
	}
	return inspectEncryptionReader(f, st.Size())
}

func inspectEncryptionReader(f *os.File, size int64) (*encryptionInfo, error) {
	if size < int64(encryptionHeaderMin) {
		return &encryptionInfo{storedSize: size, plainSize: size}, nil
	}
	head := make([]byte, encryptionHeaderMin)
	if _, err := f.ReadAt(head, 0); err != nil {
		return nil, err
	}
	if string(head[:len(encryptionMagic)]) != encryptionMagic {
		return &encryptionInfo{storedSize: size, plainSize: size}, nil
	}
	flags := head[len(encryptionMagic)]
	if flags&^byte(encryptionKnownFlags) != 0 {
		return nil, fmt.Errorf("artifact encryption header has unsupported flags %#x", flags)
	}
	idLen := int(head[len(encryptionMagic)+1])
	headerLen := len(encryptionMagic) + 1 + 1 + idLen + encryptionIVLen
	if idLen <= 0 || idLen > maxKeyIDLen || size < int64(headerLen) {
		return nil, errors.New("artifact encryption header is malformed")
	}
	header := make([]byte, headerLen)
	if _, err := f.ReadAt(header, 0); err != nil {
		return nil, err
	}
	keyID := string(header[len(encryptionMagic)+2 : len(encryptionMagic)+2+idLen])
	iv := append([]byte(nil), header[headerLen-encryptionIVLen:]...)
	tagged := flags&encryptionFlagSealed != 0
	if !tagged && size >= int64(headerLen+encryptionTagLen) {
		tail := make([]byte, len(encryptionTrailer))
		if _, err := f.ReadAt(tail, size-int64(encryptionTagLen)); err == nil && string(tail) == encryptionTrailer {
			tagged = true
		}
	}
	plainSize := size - int64(headerLen)
	if tagged {
		plainSize -= int64(encryptionTagLen)
	}
	return &encryptionInfo{
		encrypted:  true,
		header:     header,
		keyID:      keyID,
		iv:         iv,
		plainSize:  plainSize,
		storedSize: size,
		tagged:     tagged,
		flags:      flags,
	}, nil
}

// encryptingFile writes the self-describing header, encrypts every plaintext
// write and appends an HMAC trailer on Finish. The header and ciphertext are
// authenticated; the trailer itself is not.
type encryptingFile struct {
	file     *os.File
	writer   io.Writer
	mac      hash.Hash
	header   []byte
	enabled  bool
	sealed   bool
	finished bool
}

func newEncryptingFile(f *os.File, enc Encryption, id artifactIdentity) (*encryptingFile, error) {
	ew := &encryptingFile{file: f, writer: f}
	keyID, key, ok := enc.active()
	if !ok {
		return ew, nil
	}
	iv := make([]byte, encryptionIVLen)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	header, err := encryptionHeader(keyID, iv)
	if err != nil {
		return nil, err
	}
	encKey, macKey, err := deriveBoundKeys(key, id)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, macKey)
	if _, err := f.Write(header); err != nil {
		return nil, err
	}
	// The trailer authenticates the header as it will look when sealed.
	macHeader := append([]byte(nil), header...)
	macHeader[len(encryptionMagic)] |= encryptionFlagSealed
	if _, err := mac.Write(macHeader); err != nil {
		return nil, err
	}
	ew.mac = mac
	ew.header = macHeader
	ew.writer = &cipher.StreamWriter{S: cipher.NewCTR(block, iv), W: io.MultiWriter(f, mac)}
	ew.enabled = true
	return ew, nil
}

func (ew *encryptingFile) Write(p []byte) (int, error) {
	if !ew.enabled {
		return ew.file.Write(p)
	}
	return ew.writer.Write(p)
}

// Seal marks the header as complete; Finish appends the authenticated trailer.
func (ew *encryptingFile) Seal() error {
	if !ew.enabled || ew.sealed {
		return nil
	}
	ew.sealed = true
	flags := ew.header[len(encryptionMagic)] | encryptionFlagSealed
	_, err := ew.file.WriteAt([]byte{flags}, int64(len(encryptionMagic)))
	return err
}

// Finish appends the trailer. id is the full identity (including the plaintext
// digest for objects, which is only known once all content has been written).
func (ew *encryptingFile) Finish(id artifactIdentity) error {
	if !ew.enabled || ew.finished {
		return nil
	}
	ew.finished = true
	if _, err := ew.mac.Write(id.associatedData()); err != nil {
		return err
	}
	trailer := append([]byte(encryptionTrailer), ew.mac.Sum(nil)...)
	_, err := ew.file.Write(trailer)
	return err
}

// encryptedFile reads an encrypted artifact file at arbitrary plaintext
// offsets. For sealed (tagged) artifacts the whole file is authenticated once, before the first
// plaintext byte is released; the outcome is remembered, so a failed check keeps failing every
// later (and concurrent) ReadAt instead of letting a retry through.
type encryptedFile struct {
	f          *os.File
	block      cipher.Block
	key        []byte
	header     []byte
	iv         []byte
	plainSize  int64
	storedSize int64
	tagged     bool
	ad         []byte // identity associated data (v2); nil for legacy files

	verifyMu   sync.Mutex // serializes verification; ReadAt may be called concurrently
	verifyDone bool
	verifyErr  error
	stamp      fileStamp // file state observed when verification started
}

// openOptions describes what the caller expects to find. id is mandatory for
// identity-bound (v2) files. requireBound rejects legacy v1 files; it is set for
// rows recorded under the v2 scheme so a legacy file cannot be substituted.
type openOptions struct {
	id               artifactIdentity
	forceUntagged    bool
	requireEncrypted bool
	requireBound     bool
}

func openEncryptionFileReaderMode(abs string, enc Encryption, o openOptions) (contentFile, error) {
	f, err := os.Open(abs) // O_RDONLY: finalized objects are never opened for writing
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	info, err := inspectEncryptionReader(f, st.Size())
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.encrypted {
		if o.requireEncrypted {
			_ = f.Close()
			return nil, errors.New("artifact is recorded as encrypted but has no encryption header")
		}
		return &plainFile{f: f, size: info.plainSize, mod: st.ModTime(), name: f.Name()}, nil
	}
	if o.forceUntagged && info.tagged {
		info.plainSize = info.storedSize - int64(len(info.header))
		info.tagged = false
	}
	key, ok := enc.lookup(info.keyID)
	if !ok {
		_ = f.Close()
		return nil, fmt.Errorf("artifact encryption key %q is not configured", info.keyID)
	}
	bound := info.flags&encryptionFlagBound != 0
	if o.requireBound && !bound {
		_ = f.Close()
		return nil, errors.New("artifact is not identity-bound but its record requires it")
	}
	encKey, macKey := key, key
	switch {
	case bound:
		encKey, macKey, err = deriveBoundKeys(key, o.id)
	case info.flags&encryptionFlagDerived != 0:
		encKey, macKey, err = deriveArtifactKeys(key)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	var ad []byte
	if bound {
		ad = o.id.associatedData()
	}
	return &encryptedFile{
		f: f, block: block, key: macKey, header: info.header, iv: info.iv, ad: ad,
		plainSize: info.plainSize, storedSize: info.storedSize, tagged: info.tagged,
	}, nil
}

func (r *encryptedFile) Size() int64        { return r.plainSize }
func (r *encryptedFile) ModTime() time.Time { return fileModTime(r.f) }
func (r *encryptedFile) Name() string       { return r.f.Name() }

func (r *encryptedFile) Close() error { return r.f.Close() }

func (r *encryptedFile) ReadAt(p []byte, off int64) (int, error) {
	// Authenticate the entire file before releasing any plaintext. AES-CTR
	// is malleable, so a range read without the HMAC would return tampered data.
	if r.tagged {
		if err := r.verify(); err != nil {
			return 0, err
		}
	}
	if off >= r.plainSize {
		if err := r.verify(); err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if off < 0 {
		return 0, errors.New("artifact encryption: negative offset")
	}
	want := int64(len(p))
	if remain := r.plainSize - off; want > remain {
		want = remain
	}
	buf := p[:want]
	stream := ctrAt(r.block, r.iv, off)
	if _, err := r.f.ReadAt(buf, int64(len(r.header))+off); err != nil {
		if !errors.Is(err, io.EOF) || int64(len(buf)) != want {
			return 0, err
		}
	}
	// Authenticated bytes must still be the bytes on disk: an in-place write after
	// verification changes the inode's ctime/mtime/size, so refuse to release them.
	if r.tagged {
		if err := r.checkStamp(); err != nil {
			clear(buf)
			return 0, err
		}
	}
	stream.XORKeyStream(buf, buf)
	if off+want == r.plainSize {
		if err := r.verify(); err != nil {
			return int(want), err
		}
	}
	if int64(len(buf)) < int64(len(p)) {
		return len(buf), io.EOF
	}
	return len(buf), nil
}

// verify authenticates the whole file exactly once and returns the same result to every caller.
// The lock is held for the entire check, so a concurrent caller waits for the outcome rather than
// observing a half-finished "verified" state, and a failure is never forgotten.
func (r *encryptedFile) verify() error {
	if !r.tagged {
		return nil
	}
	r.verifyMu.Lock()
	defer r.verifyMu.Unlock()
	if r.verifyDone {
		return r.verifyErr
	}
	r.verifyErr = r.computeVerify()
	r.verifyDone = true
	return r.verifyErr
}

func (r *encryptedFile) computeVerify() error {
	before, err := stampOf(r.f)
	if err != nil {
		return err
	}
	if before.size != r.storedSize {
		return errors.New("artifact changed size after it was opened")
	}
	mac := hmac.New(sha256.New, r.key)
	if _, err := mac.Write(r.header); err != nil {
		return err
	}
	sr := io.NewSectionReader(r.f, int64(len(r.header)), r.plainSize)
	if _, err := io.Copy(mac, sr); err != nil {
		return err
	}
	if len(r.ad) > 0 {
		if _, err := mac.Write(r.ad); err != nil {
			return err
		}
	}
	tail := make([]byte, encryptionTagLen)
	if _, err := r.f.ReadAt(tail, r.storedSize-int64(encryptionTagLen)); err != nil {
		return err
	}
	if string(tail[:len(encryptionTrailer)]) != encryptionTrailer || !hmac.Equal(tail[len(encryptionTrailer):], mac.Sum(nil)) {
		return errors.New("artifact encryption authentication failed")
	}
	after, err := stampOf(r.f)
	if err != nil {
		return err
	}
	if after != before {
		return errors.New("artifact was modified while it was being authenticated")
	}
	r.stamp = before
	return nil
}

// checkStamp fails if the file was modified in place since it was verified.
func (r *encryptedFile) checkStamp() error {
	if err := r.verify(); err != nil {
		return err
	}
	now, err := stampOf(r.f)
	if err != nil {
		return err
	}
	if now != r.stamp {
		return errors.New("artifact was modified after it was authenticated")
	}
	return nil
}

// fileStamp identifies the state of an open file. ctime cannot be set from user
// space, so an in-place write is visible even if mtime is restored.
type fileStamp struct {
	size  int64
	mtime int64
	ctime int64
	ino   uint64
}

func stampOf(f *os.File) (fileStamp, error) {
	st, err := f.Stat()
	if err != nil {
		return fileStamp{}, err
	}
	ct, ino := statExtra(st)
	return fileStamp{size: st.Size(), mtime: st.ModTime().UnixNano(), ctime: ct, ino: ino}, nil
}

// ctrAt returns a CTR stream positioned at plaintext offset off. The offset is
// added to the IV's 128-bit counter and the intra-block remainder is skipped.
func ctrAt(block cipher.Block, iv []byte, off int64) cipher.Stream {
	counter := append([]byte(nil), iv...)
	blocks := uint64(off / aes.BlockSize)
	var add [8]byte
	binary.BigEndian.PutUint64(add[:], blocks)
	carry := uint16(0)
	for i := len(counter) - 1; i >= len(counter)-8; i-- {
		sum := uint16(counter[i]) + uint16(add[i-(len(counter)-8)]) + carry
		counter[i] = byte(sum)
		carry = sum >> 8
	}
	stream := cipher.NewCTR(block, counter)
	if rem := int(off % aes.BlockSize); rem > 0 {
		skip := make([]byte, rem)
		stream.XORKeyStream(skip, skip)
	}
	return stream
}

func fileModTime(f *os.File) time.Time {
	if st, err := f.Stat(); err == nil {
		return st.ModTime()
	}
	return time.Time{}
}
