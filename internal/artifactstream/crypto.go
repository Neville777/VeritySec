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
	"strings"
	"time"
)

const (
	encryptionMagic      = "VSA1"
	encryptionTrailer    = "VSA1END!"
	encryptionFlagSealed = 1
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

func encryptionHeader(keyID string, iv []byte) ([]byte, error) {
	if len(keyID) == 0 || len(keyID) > maxKeyIDLen {
		return nil, fmt.Errorf("artifact encryption key id length %d is invalid", len(keyID))
	}
	if len(iv) != encryptionIVLen {
		return nil, errors.New("artifact encryption iv has the wrong length")
	}
	header := make([]byte, 0, len(encryptionMagic)+1+1+len(keyID)+len(iv))
	header = append(header, encryptionMagic...)
	header = append(header, 0) // flags; bit 0 means the HMAC trailer is present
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

func newEncryptingFile(f *os.File, enc Encryption) (*encryptingFile, error) {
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
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	if _, err := f.Write(header); err != nil {
		return nil, err
	}
	// The trailer authenticates the header as it will look when sealed.
	macHeader := append([]byte(nil), header...)
	macHeader[len(encryptionMagic)] = encryptionFlagSealed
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
	_, err := ew.file.WriteAt([]byte{encryptionFlagSealed}, int64(len(encryptionMagic)))
	return err
}

func (ew *encryptingFile) Finish() error {
	if !ew.enabled || ew.finished {
		return nil
	}
	ew.finished = true
	trailer := append([]byte(encryptionTrailer), ew.mac.Sum(nil)...)
	_, err := ew.file.Write(trailer)
	return err
}

// encryptedFile reads an encrypted artifact file at arbitrary plaintext
// offsets. HMAC is verified on the first read that reaches the end; reads that
// only request a range are decrypted but not fully authenticated.
type encryptedFile struct {
	f          *os.File
	block      cipher.Block
	key        []byte
	header     []byte
	iv         []byte
	plainSize  int64
	storedSize int64
	tagged     bool
	verified   bool
	verifyErr  error
}

func openEncryptionFileReader(abs string, enc Encryption) (contentFile, error) {
	return openEncryptionFileReaderMode(abs, enc, false)
}

func openEncryptionFileReaderMode(abs string, enc Encryption, forceUntagged bool) (contentFile, error) {
	f, err := os.Open(abs)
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
		return &plainFile{f: f, size: info.plainSize, mod: st.ModTime(), name: f.Name()}, nil
	}
	if forceUntagged && info.tagged {
		info.plainSize = info.storedSize - int64(len(info.header))
		info.tagged = false
	}
	key, ok := enc.lookup(info.keyID)
	if !ok {
		_ = f.Close()
		return nil, fmt.Errorf("artifact encryption key %q is not configured", info.keyID)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &encryptedFile{
		f: f, block: block, key: key, header: info.header, iv: info.iv,
		plainSize: info.plainSize, storedSize: info.storedSize, tagged: info.tagged,
	}, nil
}

func (r *encryptedFile) Size() int64        { return r.plainSize }
func (r *encryptedFile) ModTime() time.Time { return fileModTime(r.f) }
func (r *encryptedFile) Name() string       { return r.f.Name() }

func (r *encryptedFile) Close() error { return r.f.Close() }

func (r *encryptedFile) ReadAt(p []byte, off int64) (int, error) {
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

func (r *encryptedFile) verify() error {
	if r.verified || !r.tagged {
		return r.verifyErr
	}
	r.verified = true
	mac := hmac.New(sha256.New, r.key)
	if _, err := mac.Write(r.header); err != nil {
		r.verifyErr = err
		return err
	}
	sr := io.NewSectionReader(r.f, int64(len(r.header)), r.plainSize)
	if _, err := io.Copy(mac, sr); err != nil {
		r.verifyErr = err
		return err
	}
	tail := make([]byte, encryptionTagLen)
	if _, err := r.f.ReadAt(tail, r.storedSize-int64(encryptionTagLen)); err != nil {
		r.verifyErr = err
		return err
	}
	if string(tail[:len(encryptionTrailer)]) != encryptionTrailer || !hmac.Equal(tail[len(encryptionTrailer):], mac.Sum(nil)) {
		r.verifyErr = errors.New("artifact encryption authentication failed")
	}
	return r.verifyErr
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
