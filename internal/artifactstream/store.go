// Package artifactstream persists tool output incrementally, while the tool is
// still producing it, so a dropped network connection, cancelled request or
// restart does not lose the bytes that already arrived.
//
// Capture is chunked: each execution writes bounded, fsynced segments under
// <env>/incoming/<artifact-id>/chunks/NNNNNNNN.part and records a chunk row only
// after the segment is durable. On completion the segments are hashed in order,
// concatenated into one content-addressed object and the artifact row is
// finalized as complete or partial. A restart rebuilds whatever verified prefix
// survived instead of discarding it.
package artifactstream

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/tooloutput"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

const (
	headSniffBytes = 4096
	incomingDir    = "incoming"
	objectsDir     = "objects"
	objectsTmpDir  = "tmp"
	chunksDir      = "chunks"
	manifestName   = "manifest.json"
	// encryptionSchemeLegacy rows were written before identity binding; they stay
	// readable. New rows record encryptionScheme and require identity-bound files.
	encryptionSchemeLegacy = "aes-256-ctr-hmac-sha256"
	encryptionScheme       = "aes-256-ctr-hmac-sha256+bound-v2"
	defaultChunkSize       = 8 << 20
	minChunkSize           = 64 << 10
)

// Config controls durability and size limits for streamed artifacts.
type Config struct {
	Root         string        // empty → data/environment_artifacts
	SyncInterval time.Duration // default 1s
	SyncBytes    int64         // default 1 MiB
	MaxBytes     int64         // default 512 MiB per artifact; 0 keeps the default, negative disables the cap
	ChunkBytes   int64         // sealed segment size; default 8 MiB, minimum 64 KiB
	// RetainChunks keeps the sealed segment files after the content-addressed
	// object is written. Default false: segments are folded into the object and
	// only their metadata rows remain.
	RetainChunks bool
	// ProcessMaxBytes bounds how much content a parser reads (default 32 MiB).
	ProcessMaxBytes int64
	// Encryption enables transparent at-rest encryption for new chunks and
	// objects. An empty keyring leaves files plaintext.
	Encryption Encryption
}

// Store owns the artifact root and the database rows that describe it.
type Store struct {
	cfg    Config
	db     *database.DB
	logger *zap.Logger
	enc    Encryption
}

// New creates a stream store. A nil db makes NewSink return nil (durability is
// unavailable, the tool still runs).
func New(db *database.DB, cfg Config, logger *zap.Logger) *Store {
	if strings.TrimSpace(cfg.Root) == "" {
		cfg.Root = filepath.Join("data", "environment_artifacts")
	}
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = time.Second
	}
	if cfg.SyncBytes <= 0 {
		cfg.SyncBytes = 1 << 20
	}
	if cfg.MaxBytes == 0 {
		cfg.MaxBytes = 512 << 20
	} else if cfg.MaxBytes < 0 {
		cfg.MaxBytes = 0
	}
	if cfg.ChunkBytes == 0 {
		cfg.ChunkBytes = defaultChunkSize
	}
	if cfg.ChunkBytes < minChunkSize {
		cfg.ChunkBytes = minChunkSize
	}
	if cfg.ProcessMaxBytes <= 0 {
		cfg.ProcessMaxBytes = 32 << 20
	}
	enc, err := cfg.Encryption.normalized()
	if err != nil {
		if logger != nil {
			logger.Error("artifact encryption is misconfigured; artifacts will be stored as plaintext", zap.Error(err))
		}
		enc = Encryption{}
	}
	return &Store{cfg: cfg, db: db, logger: logger, enc: enc}
}

// Root returns the absolute artifact root (best effort).
func (s *Store) Root() string {
	if s == nil {
		return ""
	}
	if abs, err := filepath.Abs(s.cfg.Root); err == nil {
		return abs
	}
	return s.cfg.Root
}

// NewSink resolves the authenticated environment from the execution context and
// returns a durable writer, or nil when no environment can be established.
func (s *Store) NewSink(ctx context.Context, toolName string) tooloutput.DurableSink {
	return s.NewSinkWithTitle(ctx, toolName, strings.TrimSpace(toolName)+" output")
}

// NewSinkWithTitle is NewSink with an explicit title (used for tool-written
// files, where the title is the file's relative path).
func (s *Store) NewSinkWithTitle(ctx context.Context, toolName, title string) tooloutput.DurableSink {
	if s == nil || s.db == nil {
		return nil
	}
	envID, projectID, convID := s.scopeFromContext(ctx)
	if envID == "" {
		return nil
	}
	execID := mcp.MCPExecutionIDFromContext(ctx)
	if strings.TrimSpace(execID) == "" {
		execID = uuid.NewString()
	}
	id := uuid.NewString()
	dirRel := filepath.ToSlash(filepath.Join(safeSegment(envID), incomingDir, id))
	dirAbs, err := s.abs(dirRel)
	if err != nil {
		return nil
	}
	row := &database.EnvironmentArtifact{
		ID:             id,
		EnvironmentID:  envID,
		ProjectID:      projectID,
		ConversationID: convID,
		ExecutionID:    execID,
		ToolName:       toolName,
		Title:          strings.TrimSpace(title),
		Kind:           database.EnvironmentArtifactKindUnknown,
		Format:         "unknown",
		Sensitivity:    database.EnvironmentArtifactSensitivityInternal,
		ContentType:    "application/octet-stream",
		State:          database.EnvironmentArtifactStreaming,
		StoragePath:    dirRel,
	}
	if s.enc.Enabled() {
		row.Encryption = encryptionScheme
	}
	if err := s.db.BeginEnvironmentArtifact(row); err != nil {
		if s.logger != nil {
			s.logger.Warn("artifact stream: begin failed", zap.String("environmentId", envID), zap.String("executionId", execID), zap.Error(err))
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Join(dirAbs, chunksDir), 0o700); err != nil {
		_ = s.db.MarkEnvironmentArtifactState(id, database.EnvironmentArtifactFailed, "create incoming directory: "+err.Error())
		return nil
	}
	return &Writer{
		store:      s,
		artifactID: id,
		envID:      envID,
		dirAbs:     dirAbs,
		dirRel:     dirRel,
		toolName:   toolName,
		title:      strings.TrimSpace(title),
		lastSync:   time.Now(),
	}
}

// IngestFile streams one regular file produced by a tool into an artifact. Used
// for sandbox work directories, so database dumps, XML reports and downloaded
// files are persisted instead of disappearing with the work directory.
func (s *Store) IngestFile(ctx context.Context, toolName, title, path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return nil
	}
	sink := s.NewSinkWithTitle(ctx, toolName, title)
	if sink == nil {
		return nil
	}
	w, ok := sink.(*Writer)
	if !ok || w == nil {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		w.Finalize(false, "open produced file: "+err.Error())
		return err
	}
	defer f.Close()
	buf := make([]byte, 256<<10)
	complete := true
	note := ""
	for {
		if ctx != nil {
			select {
			case <-ctx.Done():
				complete = false
				note = "execution ended while ingesting the produced file"
			default:
			}
		}
		if !complete {
			break
		}
		n, readErr := f.Read(buf)
		if n > 0 {
			_, _ = w.Write(buf[:n])
			if w.Truncated() {
				complete = false
				note = "produced file exceeded the configured size limit"
				break
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				complete = false
				note = "read produced file: " + readErr.Error()
			}
			break
		}
	}
	w.Finalize(complete, note)
	return nil
}

// Truncated reports whether the size cap was reached.
func (w *Writer) Truncated() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.truncated
}

// scopeFromContext reads the authorization-resolved environment. A conversation
// without an explicit environment is resolved through the database, which is the
// same environment the conversation is attached to.
func (s *Store) scopeFromContext(ctx context.Context) (envID, projectID, conversationID string) {
	if ctx == nil {
		return "", "", ""
	}
	envID = strings.TrimSpace(mcp.MCPEnvironmentIDFromContext(ctx))
	if envID == "" {
		if ref := mcp.ResolvedEnvironmentFromContext(ctx); ref != nil {
			envID = strings.TrimSpace(ref.ID)
		}
	}
	conversationID = strings.TrimSpace(mcp.MCPConversationIDFromContext(ctx))
	projectID = strings.TrimSpace(mcp.MCPProjectIDFromContext(ctx))
	if conversationID != "" {
		if projectID == "" {
			if conv, err := s.db.GetConversation(conversationID); err == nil {
				projectID = strings.TrimSpace(conv.ProjectID)
			}
		}
		if envID == "" {
			if env, err := s.db.ResolveEnvironmentForConversation(conversationID); err == nil && env != nil {
				envID = env.ID
			}
		}
	}
	if envID == "" && projectID != "" {
		envID = strings.TrimSpace(s.db.EnvironmentIDForProject(projectID))
	}
	return envID, projectID, conversationID
}

// CaptureBytes stores one completed result that was produced without an
// execution stream (external MCP tool, webshell response, C2 task result).
// It resolves the environment from ctx exactly like NewSink, so a caller with
// no authorized environment writes nothing rather than guessing one.
func (s *Store) CaptureBytes(ctx context.Context, toolName, title string, data []byte) error {
	if s == nil || s.db == nil || len(data) == 0 {
		return nil
	}
	sink := s.NewSinkWithTitle(ctx, toolName, title)
	if sink == nil {
		return nil
	}
	w, ok := sink.(*Writer)
	if !ok || w == nil {
		return nil
	}
	if _, err := w.Write(data); err != nil {
		return err
	}
	w.Finalize(true, "")
	return nil
}

type segment struct {
	abs        string
	size       int64
	storedSize int64
	sha256     string
	sealed     bool
	untagged   bool
	id         artifactIdentity // expected identity of the segment file
}

// Writer is one in-flight artifact stream. It never fails the tool pipe: write
// and sync errors are recorded and the tool keeps running.
type Writer struct {
	store      *Store
	artifactID string
	envID      string
	dirAbs     string
	dirRel     string
	toolName   string
	title      string

	mu          sync.Mutex
	file        *os.File
	data        *encryptingFile
	seq         int
	chunkOffset int64
	chunkBytes  int64
	received    int64
	sealedBytes int64
	sealed      []segment
	head        []byte
	truncated   bool
	writeErr    error
	lastSync    time.Time
	lastSynced  int64
	closed      bool
	finalized   bool
}

func (w *Writer) chunkRel(seq int) string {
	return filepath.ToSlash(filepath.Join(w.dirRel, chunksDir, fmt.Sprintf("%08d.part", seq)))
}

func (w *Writer) openChunkLocked() error {
	if w.file != nil {
		return nil
	}
	rel := w.chunkRel(w.seq)
	abs, err := w.store.abs(rel)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	data, err := newEncryptingFile(f, w.store.enc, chunkIdentity(w.envID, w.artifactID, w.seq))
	if err != nil {
		_ = f.Close()
		_ = os.Remove(abs)
		return err
	}
	w.file = f
	w.data = data
	return nil
}

// Write appends one chunk, splitting it across bounded segments and sealing each
// segment with fsync before its chunk row is recorded.
func (w *Writer) Write(p []byte) (int, error) {
	if w == nil || len(p) == 0 {
		return len(p), nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.writeErr != nil {
		return len(p), nil
	}
	original := len(p)
	if w.store.cfg.MaxBytes > 0 {
		remaining := w.store.cfg.MaxBytes - w.received
		if remaining <= 0 {
			w.truncated = true
			return original, nil
		}
		if int64(len(p)) > remaining {
			p = p[:remaining]
			w.truncated = true
		}
	}
	if len(w.head) < headSniffBytes {
		room := headSniffBytes - len(w.head)
		if room > len(p) {
			room = len(p)
		}
		w.head = append(w.head, p[:room]...)
	}
	for len(p) > 0 {
		if err := w.openChunkLocked(); err != nil {
			w.writeErr = err
			return original, nil
		}
		capacity := w.store.cfg.ChunkBytes - w.chunkBytes
		if capacity <= 0 {
			if err := w.sealChunkLocked(); err != nil {
				w.writeErr = err
				return original, nil
			}
			continue
		}
		writeLen := int64(len(p))
		if writeLen > capacity {
			writeLen = capacity
		}
		n, err := w.data.Write(p[:writeLen])
		if n > 0 {
			w.chunkBytes += int64(n)
			w.received += int64(n)
		}
		if err != nil {
			w.writeErr = err
			return original, nil
		}
		p = p[n:]
		if w.chunkBytes >= w.store.cfg.ChunkBytes {
			if err := w.sealChunkLocked(); err != nil {
				w.writeErr = err
				return original, nil
			}
		}
	}
	if time.Since(w.lastSync) >= w.store.cfg.SyncInterval || w.received-w.lastSynced >= w.store.cfg.SyncBytes {
		w.syncLocked()
	}
	return original, nil
}

// sealChunkLocked fsyncs the open segment, records its hash and rotates to the
// next segment. The DB only learns about bytes that are already on disk.
func (w *Writer) sealChunkLocked() error {
	if w.file == nil || w.chunkBytes == 0 {
		return nil
	}
	rel := w.chunkRel(w.seq)
	abs, err := w.store.abs(rel)
	if err != nil {
		return err
	}
	if w.data != nil {
		if err := w.data.Seal(); err != nil {
			return err
		}
		if err := w.data.Finish(chunkIdentity(w.envID, w.artifactID, w.seq)); err != nil {
			return err
		}
	}
	if err := w.file.Sync(); err != nil {
		return err
	}
	if err := w.file.Close(); err != nil {
		return err
	}
	w.file = nil
	w.data = nil
	sum, err := hashFile(abs)
	if err != nil {
		return err
	}
	st, serr := os.Stat(abs)
	if serr != nil {
		return serr
	}
	size := w.chunkBytes
	chunk := &database.EnvironmentArtifactChunk{
		ID:         uuid.NewString(),
		ArtifactID: w.artifactID,
		Sequence:   w.seq,
		Offset:     w.chunkOffset,
		SizeBytes:  size,
		SHA256:     sum,
		StorageKey: rel,
		DurableAt:  time.Now().UTC(),
	}
	if err := w.store.db.AppendEnvironmentArtifactChunk(chunk); err != nil {
		return err
	}
	w.sealed = append(w.sealed, segment{abs: abs, size: size, storedSize: st.Size(), sha256: sum, sealed: true, id: chunkIdentity(w.envID, w.artifactID, w.seq)})
	w.sealedBytes += size
	w.chunkOffset += size
	w.chunkBytes = 0
	w.seq++
	w.lastSynced = w.sealedBytes
	w.writeManifestLocked(database.EnvironmentArtifactStreaming)
	if err := w.store.db.UpdateEnvironmentArtifactCounters(w.artifactID, w.received, w.sealedBytes); err != nil && w.store.logger != nil {
		w.store.logger.Warn("artifact stream: counter update failed", zap.String("artifactId", w.artifactID), zap.Error(err))
	}
	return nil
}

func (w *Writer) syncLocked() {
	if w.file == nil {
		return
	}
	if err := w.file.Sync(); err != nil {
		w.writeErr = err
		return
	}
	w.lastSync = time.Now()
	w.lastSynced = w.sealedBytes + w.chunkBytes
	_ = w.store.db.UpdateEnvironmentArtifactCounters(w.artifactID, w.received, w.lastSynced)
}

type manifest struct {
	ArtifactID  string          `json:"artifact_id"`
	Environment string          `json:"environment_id"`
	Tool        string          `json:"tool"`
	Title       string          `json:"title,omitempty"`
	State       string          `json:"state"`
	Received    int64           `json:"received_bytes"`
	Durable     int64           `json:"durable_bytes"`
	Chunks      []manifestChunk `json:"chunks"`
	Updated     time.Time       `json:"updated_at"`
}

type manifestChunk struct {
	Sequence int    `json:"sequence"`
	Size     int64  `json:"size_bytes"`
	SHA256   string `json:"sha256"`
}

func (w *Writer) writeManifestLocked(state string) {
	chunks := make([]manifestChunk, 0, len(w.sealed))
	for _, c := range w.sealed {
		chunks = append(chunks, manifestChunk{Size: c.size, SHA256: c.sha256})
	}
	for i := range chunks {
		chunks[i].Sequence = i
	}
	m := manifest{
		ArtifactID:  w.artifactID,
		Environment: w.envID,
		Tool:        w.toolName,
		Title:       w.title,
		State:       state,
		Received:    w.received,
		Durable:     w.sealedBytes,
		Chunks:      chunks,
		Updated:     time.Now().UTC(),
	}
	body, err := json.Marshal(m)
	if err != nil {
		return
	}
	path := filepath.Join(w.dirAbs, manifestName)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

// Finalize closes the stream. complete=false marks the artifact partial; the
// bytes that arrived are still consolidated into an object and remain readable.
func (w *Writer) Finalize(complete bool, note string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.finalized {
		w.mu.Unlock()
		return
	}
	w.finalized = true
	if err := w.sealChunkLocked(); err != nil && w.writeErr == nil {
		w.writeErr = err
	}
	size := w.received
	head := append([]byte(nil), w.head...)
	truncated := w.truncated
	writeErr := w.writeErr
	segs := append([]segment(nil), w.sealed...)
	w.closed = true
	w.writeManifestLocked(database.EnvironmentArtifactPartial)
	w.mu.Unlock()

	if writeErr != nil {
		complete = false
		if note == "" {
			note = "write error: " + writeErr.Error()
		}
	}
	if truncated {
		complete = false
		if note == "" {
			note = "artifact exceeded the configured size limit"
		}
	}
	if size == 0 {
		_ = os.RemoveAll(w.dirAbs)
		state := database.EnvironmentArtifactComplete
		if !complete {
			state = database.EnvironmentArtifactFailed
		}
		_ = w.store.db.FinishEnvironmentArtifact(w.artifactID, "", "", database.EnvironmentArtifactKindUnknown, "unknown", database.EnvironmentArtifactSensitivityInternal, "application/octet-stream", state, note, 0, false)
		return
	}
	sha, objectRel, storedSize, mismatch, err := w.store.buildObject(w.envID, segs)
	if err != nil {
		_ = w.store.db.MarkEnvironmentArtifactState(w.artifactID, database.EnvironmentArtifactFailed, "consolidate chunks: "+err.Error())
		return
	}
	if mismatch {
		complete = false
		if note == "" {
			note = "a sealed chunk no longer matched its recorded hash"
		}
	}
	kind, format, contentType := ClassifyArtifact(head, w.toolName, w.title)
	sensitivity := sensitivityFor(kind, format, w.title, head)
	_ = w.store.db.StageEnvironmentArtifactObject(w.artifactID, sha, objectRel, storedSize)
	state := database.EnvironmentArtifactComplete
	if !complete {
		state = database.EnvironmentArtifactPartial
	}
	_ = w.store.db.FinishEnvironmentArtifact(w.artifactID, sha, objectRel, kind, format, sensitivity, contentType, state, note, storedSize, truncated)
	w.store.consolidateChunks(w.artifactID, w.dirAbs, w.dirRel)
	if proc := processorFor(format); proc != "" {
		_ = w.store.db.EnqueueEnvironmentArtifactProcessing(w.artifactID, w.envID, proc, ProcessorVersion)
	}
}

// Abandon closes the descriptor without finalizing, leaving the row "streaming"
// and the sealed segments on disk. Used by recovery tests and crash simulation.
func (w *Writer) Abandon() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.closed = true
	if w.file != nil {
		_ = w.file.Sync()
		_ = w.file.Close()
		w.file = nil
		w.data = nil
	}
}

func (s *Store) consolidateChunks(artifactID, dirAbs, dirRel string) {
	if s.cfg.RetainChunks {
		return
	}
	_ = os.RemoveAll(filepath.Join(dirAbs, chunksDir))
	_ = s.db.MarkEnvironmentArtifactChunksConsolidated(artifactID)
	_ = os.RemoveAll(dirAbs)
}

// buildObject concatenates segments in order into one content-addressed object
// and returns its sha256, relative path and size.
func (s *Store) buildObject(envID string, segs []segment) (sha, objectRel string, size int64, mismatch bool, err error) {
	tmpRel := filepath.ToSlash(filepath.Join(safeSegment(envID), objectsDir, objectsTmpDir, uuid.NewString()))
	tmpAbs, err := s.abs(tmpRel)
	if err != nil {
		return "", "", 0, false, err
	}
	if err := os.MkdirAll(filepath.Dir(tmpAbs), 0o700); err != nil {
		return "", "", 0, false, err
	}
	out, err := os.OpenFile(tmpAbs, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", "", 0, false, err
	}
	encOut, err := newEncryptingFile(out, s.enc, objectIdentity(envID, ""))
	if err != nil {
		_ = out.Close()
		_ = os.Remove(tmpAbs)
		return "", "", 0, false, err
	}
	h := sha256.New()
	for _, seg := range segs {
		st, serr := os.Stat(seg.abs)
		stored := seg.storedSize
		if stored == 0 {
			stored = seg.size
		}
		if serr != nil || st.Size() != stored {
			_ = out.Close()
			_ = os.Remove(tmpAbs)
			return "", "", 0, false, fmt.Errorf("segment %s is missing or changed size", seg.abs)
		}
		in, oerr := openEncryptionFileReaderMode(seg.abs, s.enc, openOptions{id: seg.id, forceUntagged: seg.untagged})
		if oerr != nil {
			_ = out.Close()
			_ = os.Remove(tmpAbs)
			return "", "", 0, false, oerr
		}
		if in.Size() != seg.size {
			_ = in.Close()
			_ = out.Close()
			_ = os.Remove(tmpAbs)
			return "", "", 0, false, fmt.Errorf("segment %s has an unexpected plaintext size", seg.abs)
		}
		_, cerr := io.Copy(io.MultiWriter(encOut, h), io.NewSectionReader(in, 0, in.Size()))
		_ = in.Close()
		if cerr != nil {
			_ = out.Close()
			_ = os.Remove(tmpAbs)
			return "", "", 0, false, cerr
		}
		if seg.sealed && seg.sha256 != "" {
			sum, herr := hashFile(seg.abs)
			if herr != nil || sum != seg.sha256 {
				mismatch = true
			}
		}
		size += seg.size
	}
	if err := encOut.Seal(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpAbs)
		return "", "", 0, mismatch, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if err := encOut.Finish(objectIdentity(envID, sum)); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpAbs)
		return "", "", 0, mismatch, err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpAbs)
		return "", "", 0, mismatch, err
	}
	// Finalized objects are immutable: drop write permission before publishing.
	if err := out.Chmod(0o400); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpAbs)
		return "", "", 0, mismatch, err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpAbs)
		return "", "", 0, mismatch, err
	}
	objectRel = s.objectPath(envID, sum)
	objectAbs, err := s.abs(objectRel)
	if err != nil {
		_ = os.Remove(tmpAbs)
		return "", "", 0, mismatch, err
	}
	if err := os.MkdirAll(filepath.Dir(objectAbs), 0o700); err != nil {
		_ = os.Remove(tmpAbs)
		return "", "", 0, mismatch, err
	}
	if s.existingObjectIsValid(objectAbs, envID, sum, size) {
		_ = os.Remove(tmpAbs) // identical content already stored and authentic
	} else if err := os.Rename(tmpAbs, objectAbs); err != nil {
		_ = os.Remove(tmpAbs)
		return "", "", 0, mismatch, err
	} else {
		syncDir(filepath.Dir(objectAbs))
	}
	return sum, objectRel, size, mismatch, nil
}

// existingObjectIsValid reports whether an object already at the content address
// is an authentic, identity-bound copy of exactly this content. Anything else
// (corrupt, foreign, legacy-format or plaintext) is atomically replaced.
func (s *Store) existingObjectIsValid(objAbs, envID, sum string, size int64) bool {
	if _, err := os.Stat(objAbs); err != nil {
		return false
	}
	f, err := openEncryptionFileReaderMode(objAbs, s.enc, openOptions{id: objectIdentity(envID, sum), requireEncrypted: s.enc.Enabled(), requireBound: s.enc.Enabled()})
	if err != nil {
		return false
	}
	defer f.Close()
	if f.Size() != size {
		return false
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, 0, f.Size())); err != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == sum
}

// Recover finalizes rows left in "streaming" by a previous process. Sealed,
// hash-verified chunks are rebuilt into a partial object; unsealed trailing
// bytes are kept as-is; a row with nothing recoverable is marked failed.
func (s *Store) Recover(ctx context.Context) (recovered, failed int, err error) {
	if s == nil || s.db == nil {
		return 0, 0, nil
	}
	rows, err := s.db.ListStreamingEnvironmentArtifacts()
	if err != nil {
		return 0, 0, err
	}
	for _, a := range rows {
		select {
		case <-ctx.Done():
			return recovered, failed, ctx.Err()
		default:
		}
		if s.recoverArtifact(a) {
			recovered++
		} else {
			failed++
		}
	}
	return recovered, failed, nil
}

func (s *Store) recoverArtifact(a *database.EnvironmentArtifact) bool {
	dirAbs, derr := s.abs(a.StoragePath)
	isDir := false
	if derr == nil {
		if st, serr := os.Stat(dirAbs); serr == nil && st.IsDir() {
			isDir = true
		}
	}
	sealed, _ := s.db.ListEnvironmentArtifactChunks(a.ID)
	sealedCount := len(sealed)
	var segs []segment
	for _, c := range sealed {
		abs, e := s.abs(c.StorageKey)
		if e != nil {
			break
		}
		info, e := inspectEncryptionFile(abs)
		if e != nil || info.plainSize != c.SizeBytes && !(info.encrypted && info.tagged && !trailerMagicPresent(abs, info.storedSize) && info.storedSize-int64(len(info.header)) == c.SizeBytes) {
			break
		}
		if a.Encryption != "" && !info.encrypted {
			break
		}
		if info.encrypted && !info.tagged {
			break
		}
		if info.encrypted && info.tagged && !trailerMagicPresent(abs, info.storedSize) {
			// Seal flag persisted but the trailer write was lost mid-write. The
			// recorded size still matches the decryptable prefix, so keep the
			// chunk as untagged trailing bytes rather than dropping it.
			segs = append(segs, segment{abs: abs, size: c.SizeBytes, storedSize: info.storedSize, sha256: c.SHA256, sealed: true, untagged: true, id: chunkIdentity(a.EnvironmentID, a.ID, c.Sequence)})
			continue
		}
		sum, e := hashFile(abs)
		if e != nil || sum != c.SHA256 {
			break
		}
		segs = append(segs, segment{abs: abs, size: c.SizeBytes, storedSize: info.storedSize, sha256: c.SHA256, sealed: true, id: chunkIdentity(a.EnvironmentID, a.ID, c.Sequence)})
	}
	sealedFailure := sealedCount > 0 && len(segs) < sealedCount
	unsealed := 0
	if isDir && !sealedFailure {
		for _, f := range listChunkFiles(filepath.Join(dirAbs, chunksDir), s.enc, a.EnvironmentID, a.ID, a.Encryption != "", a.Encryption == encryptionScheme, len(segs)) {
			if f.invalidTag {
				// Only the verified prefix may be consolidated; a chunk that
				// was sealed and now fails authentication ends the trust chain.
				break
			}
			if f.seq < len(segs) || f.size <= 0 {
				continue
			}
			segs = append(segs, segment{abs: f.abs, size: f.size, storedSize: f.storedSize, untagged: f.untagged, id: chunkIdentity(a.EnvironmentID, a.ID, f.seq)})
			unsealed++
		}
	}
	if len(segs) > 0 {
		sha, objectRel, size, mismatch, err := s.buildObject(a.EnvironmentID, segs)
		if err != nil {
			_ = s.db.MarkEnvironmentArtifactState(a.ID, database.EnvironmentArtifactFailed, "consolidate recovered chunks: "+err.Error())
			return false
		}
		head, _ := s.readArtifactHead(segs[0].abs, headSniffBytes, openOptions{id: segs[0].id, requireEncrypted: a.Encryption != ""})
		kind, format, contentType := ClassifyArtifact(head, a.ToolName, a.Title)
		sensitivity := sensitivityFor(kind, format, a.Title, head)
		note := "recovered after restart; stream ended without a completion record"
		if unsealed > 0 || mismatch {
			note = "recovered after restart; kept the verified prefix and any bytes written after the last seal"
		}
		if sealedFailure {
			note = "recovered after restart; a sealed chunk failed verification, so only the verified prefix was kept"
		}
		_ = s.db.StageEnvironmentArtifactObject(a.ID, sha, objectRel, size)
		if ferr := s.db.FinishEnvironmentArtifact(a.ID, sha, objectRel, kind, format, sensitivity, contentType, database.EnvironmentArtifactPartial, note, size, false); ferr != nil {
			return false
		}
		if isDir {
			s.consolidateChunks(a.ID, dirAbs, a.StoragePath)
		}
		if proc := processorFor(format); proc != "" {
			_ = s.db.EnqueueEnvironmentArtifactProcessing(a.ID, a.EnvironmentID, proc, ProcessorVersion)
		}
		return true
	}
	// Legacy single-file capture, or an object renamed before the final update.
	if isDir {
		if s.linkStagedObject(a) {
			_ = os.RemoveAll(dirAbs)
			return true
		}
		_ = os.RemoveAll(dirAbs)
		_ = s.db.MarkEnvironmentArtifactState(a.ID, database.EnvironmentArtifactFailed, "no durable chunks were found after restart")
		return false
	}
	if derr == nil {
		if st, serr := os.Stat(dirAbs); serr == nil && st.Mode().IsRegular() {
			return s.recoverLegacyFile(a, dirAbs, st.Size())
		}
	}
	if s.linkStagedObject(a) {
		return true
	}
	_ = s.db.MarkEnvironmentArtifactState(a.ID, database.EnvironmentArtifactFailed, "stream file was not found after restart")
	return false
}

// linkStagedObject completes a row whose object was renamed into place before
// the final update was recorded. It never re-derives metadata the row did not
// already contain.
func (s *Store) linkStagedObject(a *database.EnvironmentArtifact) bool {
	if a.SHA256 == "" || a.ObjectPath == "" {
		return false
	}
	objAbs, err := s.abs(a.ObjectPath)
	if err != nil {
		return false
	}
	ost, err := os.Stat(objAbs)
	if err != nil || !ost.Mode().IsRegular() {
		return false
	}
	kind, format, contentType := a.Kind, a.Format, a.ContentType
	if kind == "" || kind == database.EnvironmentArtifactKindUnknown {
		head, _ := s.readArtifactHead(objAbs, headSniffBytes, openOptions{id: objectIdentity(a.EnvironmentID, a.SHA256), requireEncrypted: a.Encryption != "", requireBound: a.Encryption == encryptionScheme})
		kind, format, contentType = ClassifyArtifact(head, a.ToolName, a.Title)
	}
	sensitivity := a.Sensitivity
	if sensitivity == "" {
		sensitivity = sensitivityFor(kind, format, a.Title, nil)
	}
	_ = s.db.FinishEnvironmentArtifact(a.ID, a.SHA256, a.ObjectPath, kind, format, sensitivity, contentType, database.EnvironmentArtifactPartial, "recovered after restart; object was stored but the completion record was lost", ost.Size(), false)
	return true
}

func (s *Store) recoverLegacyFile(a *database.EnvironmentArtifact, abs string, size int64) bool {
	sha, objectRel, storedSize, _, err := s.buildObject(a.EnvironmentID, []segment{{abs: abs, size: size, storedSize: size}})
	if err != nil {
		_ = s.db.MarkEnvironmentArtifactState(a.ID, database.EnvironmentArtifactFailed, "promote recovered file: "+err.Error())
		return false
	}
	head, _ := s.readArtifactHead(abs, headSniffBytes, openOptions{requireEncrypted: a.Encryption != ""})
	kind, format, contentType := ClassifyArtifact(head, a.ToolName, a.Title)
	sensitivity := sensitivityFor(kind, format, a.Title, head)
	_ = os.Remove(abs)
	if ferr := s.db.FinishEnvironmentArtifact(a.ID, sha, objectRel, kind, format, sensitivity, contentType, database.EnvironmentArtifactPartial, "recovered after restart; stream ended without a completion record", storedSize, false); ferr != nil {
		return false
	}
	if proc := processorFor(format); proc != "" {
		_ = s.db.EnqueueEnvironmentArtifactProcessing(a.ID, a.EnvironmentID, proc, ProcessorVersion)
	}
	return true
}

type chunkFile struct {
	seq        int
	abs        string
	size       int64
	storedSize int64
	untagged   bool
	// invalidTag marks a chunk whose writer sealed it (header flag or trailer)
	// but whose authentication now fails. It must never be reinterpreted as
	// untagged trailing bytes: the seal proves the file was finalized, so the
	// damage is corruption, not an interrupted write.
	invalidTag bool
}

func listChunkFiles(dir string, enc Encryption, envID, artifactID string, requireEncrypted, requireBound bool, sealedCount int) []chunkFile {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []chunkFile
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".part") {
			continue
		}
		seq, err := strconv.Atoi(strings.TrimSuffix(name, ".part"))
		if err != nil {
			continue
		}
		full := filepath.Join(dir, name)
		encInfo, eerr := inspectEncryptionFile(full)
		if eerr != nil || encInfo.plainSize <= 0 {
			continue
		}
		if requireEncrypted && !encInfo.encrypted {
			continue
		}
		untagged := encInfo.encrypted && !encInfo.tagged
		invalidTag := false
		size := encInfo.plainSize
		if encInfo.tagged && seq >= sealedCount {
			if !trailerMagicPresent(full, encInfo.storedSize) {
				// Seal flag persisted but the trailer write was lost: this is an
				// interrupted write, not corruption, so keep the decryptable
				// prefix like any other untagged trailing chunk.
				untagged = true
				size = encInfo.storedSize - int64(len(encInfo.header))
			} else {
				r, rerr := openEncryptionFileReaderMode(full, enc, openOptions{id: chunkIdentity(envID, artifactID, seq), requireBound: requireBound})
				if rerr == nil {
					_, rerr = io.Copy(io.Discard, io.NewSectionReader(r, 0, r.Size()))
					_ = r.Close()
				}
				if rerr != nil {
					invalidTag = true
				}
			}
		}
		out = append(out, chunkFile{seq: seq, abs: full, size: size, storedSize: encInfo.storedSize, untagged: untagged, invalidTag: invalidTag})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

// Open returns the stored content for serving. For a streaming artifact it
// serves the chunk files in order; for a finalized artifact it serves the object.
// The artifact row supplies the identity the file must be bound to: a sealed file
// copied from another artifact or environment fails authentication. For finalized
// artifacts the row's plaintext SHA-256 and size are checked by Content.Authenticate.
func (s *Store) Open(a *database.EnvironmentArtifact) (*Content, error) {
	if s == nil || a == nil || strings.TrimSpace(a.StoragePath) == "" {
		return nil, errors.New("artifact has no stored content")
	}
	abs, err := s.abs(a.StoragePath)
	if err != nil {
		return nil, err
	}
	requireEncrypted := a.Encryption != ""
	requireBound := a.Encryption == encryptionScheme
	requireTagged := requireEncrypted && a.State != database.EnvironmentArtifactStreaming
	finalized := a.State != database.EnvironmentArtifactStreaming
	objOpts := openOptions{id: objectIdentity(a.EnvironmentID, a.SHA256), requireEncrypted: requireEncrypted, requireBound: requireBound}
	withExpectation := func(c *Content) *Content {
		if finalized && a.SHA256 != "" {
			c.expectSHA, c.expectSize, c.hasExpect = a.SHA256, a.SizeBytes, true
		}
		return c
	}
	st, err := os.Stat(abs)
	if err == nil && st.Mode().IsRegular() {
		f, oerr := openFinalContentFile(abs, s.enc, objOpts, requireTagged)
		if oerr != nil {
			return nil, oerr
		}
		return withExpectation(newFileContent(f)), nil
	}
	if err == nil && st.IsDir() {
		chunks := listChunkFiles(filepath.Join(abs, chunksDir), s.enc, a.EnvironmentID, a.ID, requireEncrypted, requireBound, 0)
		if len(chunks) > 0 {
			return openChunkContent(chunks, s.enc, a, requireTagged)
		}
	}
	if a.ObjectPath != "" {
		if objAbs, oerr := s.abs(a.ObjectPath); oerr == nil {
			if ost, serr := os.Stat(objAbs); serr == nil && ost.Mode().IsRegular() {
				f, ferr := openFinalContentFile(objAbs, s.enc, objOpts, requireTagged)
				if ferr != nil {
					return nil, ferr
				}
				return withExpectation(newFileContent(f)), nil
			}
		}
	}
	return nil, os.ErrNotExist
}

// OpenChunk opens one retained, sealed chunk of an artifact, bound to the
// artifact's identity and the chunk's sequence number.
func (s *Store) OpenChunk(a *database.EnvironmentArtifact, ch *database.EnvironmentArtifactChunk) (*Content, error) {
	if s == nil || a == nil || ch == nil {
		return nil, errors.New("artifact chunk is not available")
	}
	if ch.ArtifactID != a.ID {
		return nil, errors.New("chunk does not belong to this artifact")
	}
	abs, err := s.abs(ch.StorageKey)
	if err != nil {
		return nil, err
	}
	requireEncrypted := a.Encryption != ""
	f, err := openFinalContentFile(abs, s.enc, openOptions{
		id:               chunkIdentity(a.EnvironmentID, a.ID, ch.Sequence),
		requireEncrypted: requireEncrypted,
		requireBound:     a.Encryption == encryptionScheme,
	}, requireEncrypted)
	if err != nil {
		return nil, err
	}
	return newFileContent(f), nil
}

func openFinalContentFile(abs string, enc Encryption, o openOptions, requireTagged bool) (contentFile, error) {
	f, err := openEncryptionFileReaderMode(abs, enc, o)
	if err != nil {
		return nil, err
	}
	if ef, ok := f.(*encryptedFile); ok && requireTagged && !ef.tagged {
		_ = f.Close()
		return nil, errors.New("encrypted artifact has no authenticated trailer")
	}
	return f, nil
}

func openChunkContent(chunks []chunkFile, enc Encryption, a *database.EnvironmentArtifact, requireTagged bool) (*Content, error) {
	c := &Content{name: chunks[0].abs}
	var off int64
	for _, ch := range chunks {
		if ch.size <= 0 {
			continue
		}
		if ch.invalidTag {
			_ = c.Close()
			return nil, errors.New("artifact chunk failed authentication")
		}
		f, err := openFinalContentFile(ch.abs, enc, openOptions{id: chunkIdentity(a.EnvironmentID, a.ID, ch.seq), requireBound: a.Encryption == encryptionScheme}, requireTagged)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		c.files = append(c.files, f)
		c.offsets = append(c.offsets, off)
		c.sizes = append(c.sizes, f.Size())
		off += f.Size()
	}
	if len(c.files) == 0 {
		return nil, os.ErrNotExist
	}
	c.size = off
	if st, err := os.Stat(c.name); err == nil {
		c.mod = st.ModTime()
	}
	return c, nil
}

// Verify recomputes the artifact's content hash and compares it with the row.
func (s *Store) Verify(a *database.EnvironmentArtifact) (content *Content, sha string, size int64, err error) {
	content, err = s.Open(a)
	if err != nil {
		return nil, "", 0, err
	}
	h := sha256.New()
	// Raw read: Verify reports the observed digest even when it differs from the
	// row, so it must bypass the fail-closed gate that Read/ReadAt enforce.
	size, err = io.Copy(h, io.NewSectionReader(rawContent{content}, 0, content.Size()))
	if err != nil {
		_ = content.Close()
		return nil, "", size, err
	}
	_, _ = content.Seek(0, io.SeekStart)
	return content, hex.EncodeToString(h.Sum(nil)), size, nil
}

func (s *Store) abs(rel string) (string, error) {
	root, err := filepath.Abs(s.cfg.Root)
	if err != nil {
		return "", err
	}
	clean := filepath.Clean(filepath.FromSlash(strings.TrimSpace(rel)))
	if clean == "." || strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
		return "", fmt.Errorf("artifact path escapes the artifact root: %q", rel)
	}
	full := filepath.Join(root, clean)
	if r, rerr := filepath.Rel(root, full); rerr != nil || strings.HasPrefix(r, "..") {
		return "", fmt.Errorf("artifact path escapes the artifact root: %q", rel)
	}
	return full, nil
}

func safeSegment(v string) string {
	v = strings.TrimSpace(v)
	v = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}, v)
	if v == "" {
		return "environment"
	}
	return v
}

func (s *Store) objectPath(envID, sum string) string {
	if s.enc.Enabled() {
		return filepath.ToSlash(filepath.Join(safeSegment(envID), objectsDir, "enc", objectPrefix(sum), sum))
	}
	return objectPath(envID, sum)
}

func objectPrefix(sum string) string {
	if len(sum) >= 2 {
		return sum[:2]
	}
	return "00"
}

func objectPath(envID, sum string) string {
	return filepath.ToSlash(filepath.Join(safeSegment(envID), objectsDir, objectPrefix(sum), sum))
}

// trailerMagicPresent reports whether the authenticated trailer bytes exist at
// the end of the file. A sealed flag without these bytes is an interrupted
// write; the bytes present with a failed MAC are corruption.
func trailerMagicPresent(path string, storedSize int64) bool {
	if storedSize < int64(encryptionTagLen) {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	tail := make([]byte, len(encryptionTrailer))
	if _, err := f.ReadAt(tail, storedSize-int64(encryptionTagLen)); err != nil {
		return false
	}
	return string(tail) == encryptionTrailer
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readHead(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	read, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:read], nil
}

// readArtifactHead returns a plaintext prefix whether the file is encrypted or
// legacy plaintext. Classification must never inspect ciphertext.
func (s *Store) readArtifactHead(path string, n int, o openOptions) ([]byte, error) {
	r, err := openEncryptionFileReaderMode(path, s.enc, o)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if int64(n) > r.Size() {
		n = int(r.Size())
	}
	buf := make([]byte, n)
	read, err := r.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:read], nil
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// Classify inspects the first bytes and returns (kind, format, content_type).
// Kind answers what the data is; format answers how it is encoded; content type
// is the MIME hint used for serving. They are deliberately separate properties.
func Classify(head []byte) (kind, format, contentType string) {
	if len(head) == 0 {
		return database.EnvironmentArtifactKindUnknown, "unknown", "application/octet-stream"
	}
	lower := strings.ToLower(strings.TrimSpace(string(head)))
	switch {
	case strings.HasPrefix(string(head), "\x89PNG\r\n\x1a\n"):
		return database.EnvironmentArtifactKindFileCollect, "png", "image/png"
	case len(head) > 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF:
		return database.EnvironmentArtifactKindFileCollect, "jpeg", "image/jpeg"
	case strings.HasPrefix(string(head), "GIF87a"), strings.HasPrefix(string(head), "GIF89a"):
		return database.EnvironmentArtifactKindFileCollect, "gif", "image/gif"
	case strings.HasPrefix(string(head), "%PDF-"):
		return database.EnvironmentArtifactKindReport, "pdf", "application/pdf"
	case len(head) > 4 && head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4:
		return database.EnvironmentArtifactKindArchive, "zip", "application/zip"
	case len(head) > 2 && head[0] == 0x1F && head[1] == 0x8B:
		return database.EnvironmentArtifactKindArchive, "gzip", "application/gzip"
	case strings.HasPrefix(string(head), "SQLite format 3\x00"):
		return database.EnvironmentArtifactKindDBDump, "sqlite", "application/vnd.sqlite3"
	case len(head) > 4 && head[0] == 0xD4 && head[1] == 0xC3 && head[2] == 0xB2 && head[3] == 0xA1:
		return database.EnvironmentArtifactKindNetCapture, "pcap", "application/vnd.tcpdump.pcap"
	case len(head) > 4 && head[0] == 0x0A && head[1] == 0x0D && head[2] == 0x0D && head[3] == 0x0A:
		return database.EnvironmentArtifactKindNetCapture, "pcapng", "application/octet-stream"
	}
	if !looksLikeText(head) {
		return database.EnvironmentArtifactKindUnknown, "binary", "application/octet-stream"
	}
	switch {
	case strings.HasPrefix(lower, "<!doctype html"), strings.HasPrefix(lower, "<html"):
		return database.EnvironmentArtifactKindToolOutput, "html", "text/html; charset=utf-8"
	case strings.HasPrefix(lower, "<?xml"):
		return database.EnvironmentArtifactKindToolOutput, "xml", "application/xml"
	case (strings.HasPrefix(lower, "{") || strings.HasPrefix(lower, "[")) && jsonLike(lower):
		return database.EnvironmentArtifactKindToolOutput, "json", "application/json"
	case sqlLike(lower):
		return database.EnvironmentArtifactKindDBDump, "sql", "application/sql; charset=utf-8"
	case csvLike(head):
		return database.EnvironmentArtifactKindToolOutput, "csv", "text/csv; charset=utf-8"
	}
	ct := http.DetectContentType(head)
	if !strings.HasPrefix(ct, "text/") {
		ct = "text/plain; charset=utf-8"
	}
	return database.EnvironmentArtifactKindToolOutput, "text", ct
}

// ClassifyArtifact refines the content-based classification with the tool name
// and title, which are hints (never authority) about what the bytes represent.
func ClassifyArtifact(head []byte, toolName, title string) (kind, format, contentType string) {
	kind, format, contentType = Classify(head)
	hint := strings.ToLower(strings.TrimSpace(toolName) + " " + strings.TrimSpace(title))
	fromFile := strings.HasPrefix(strings.ToLower(strings.TrimSpace(title)), "file:")
	if fromFile && kind == database.EnvironmentArtifactKindToolOutput {
		kind = database.EnvironmentArtifactKindFileCollect
	}
	switch {
	case strings.Contains(strings.ToLower(string(head)), "begin openssh private key"),
		strings.Contains(strings.ToLower(string(head)), "begin rsa private key"),
		strings.Contains(strings.ToLower(string(head)), "begin dsa private key"),
		strings.Contains(strings.ToLower(string(head)), "begin ec private key"),
		strings.Contains(strings.ToLower(string(head)), "begin private key"):
		kind = database.EnvironmentArtifactKindCredential
	case strings.Contains(hint, ".pcap"):
		kind, format, contentType = database.EnvironmentArtifactKindNetCapture, "pcap", "application/vnd.tcpdump.pcap"
	case strings.Contains(hint, ".har"):
		kind, format, contentType = database.EnvironmentArtifactKindHTTPCapture, "har", "application/json"
	case strings.Contains(hint, ".sql"):
		kind, format, contentType = database.EnvironmentArtifactKindDBDump, "sql", "application/sql; charset=utf-8"
	case strings.Contains(hint, "shadow"), strings.Contains(hint, "hashdump"), strings.Contains(hint, "secretsdump"), strings.Contains(hint, "ntds"):
		if kind == database.EnvironmentArtifactKindToolOutput || kind == database.EnvironmentArtifactKindFileCollect {
			kind = database.EnvironmentArtifactKindCredential
		}
	case strings.Contains(hint, "id_rsa"), strings.Contains(hint, ".pem"), strings.Contains(hint, ".ppk"), strings.Contains(hint, "private key"):
		kind = database.EnvironmentArtifactKindCredential
	case kind == database.EnvironmentArtifactKindDBDump && strings.Contains(strings.ToLower(string(head)), "begin openssh private key"):
		kind = database.EnvironmentArtifactKindCredential
	}
	return kind, format, contentType
}

// sensitivityFor assigns a content-exposure class from the kind and format. It
// is a policy hint; a caller may tighten it before leaving the environment.
func sensitivityFor(kind, format, title string, head []byte) string {
	switch kind {
	case database.EnvironmentArtifactKindCredential:
		return database.EnvironmentArtifactSensitivitySecret
	case database.EnvironmentArtifactKindDBDump:
		return database.EnvironmentArtifactSensitivityRestricted
	case database.EnvironmentArtifactKindArchive:
		if format == "zip" || format == "gzip" {
			return database.EnvironmentArtifactSensitivitySensitive
		}
		return database.EnvironmentArtifactSensitivitySensitive
	case database.EnvironmentArtifactKindFileCollect, database.EnvironmentArtifactKindNetCapture:
		return database.EnvironmentArtifactSensitivitySensitive
	case database.EnvironmentArtifactKindSourceCode:
		return database.EnvironmentArtifactSensitivitySensitive
	case database.EnvironmentArtifactKindHTTPCapture:
		return database.EnvironmentArtifactSensitivityInternal
	}
	return database.EnvironmentArtifactSensitivityInternal
}

func looksLikeText(b []byte) bool {
	if bytesCountNUL(b) > 0 {
		return false
	}
	if utf8.Valid(b) {
		return true
	}
	printable := 0
	for _, c := range b {
		if c >= 0x20 || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return printable*100/len(b) >= 90
}

func bytesCountNUL(b []byte) int {
	n := 0
	for _, c := range b {
		if c == 0 {
			n++
		}
	}
	return n
}

func jsonLike(s string) bool {
	return strings.Contains(s, "\":") || strings.Contains(s, "\"") || strings.Contains(s, ":")
}

func sqlLike(s string) bool {
	for _, p := range []string{"create table", "insert into", "select ", "alter table", "pragma ", "-- mysql", "-- postgres"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func csvLike(b []byte) bool {
	lines := strings.Split(string(b), "\n")
	if len(lines) < 2 {
		return false
	}
	delims := []string{",", ";", "\t"}
	for _, d := range delims {
		first := strings.Count(lines[0], d)
		if first < 1 {
			continue
		}
		consistent := true
		for _, line := range lines[1:] {
			line = strings.TrimRight(line, "\r")
			if line == "" {
				continue
			}
			if strings.Count(line, d) != first {
				consistent = false
				break
			}
		}
		if consistent {
			return true
		}
	}
	return false
}
