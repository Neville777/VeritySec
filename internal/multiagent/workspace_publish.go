package multiagent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"veritysec/internal/project"
)

const (
	// PublishManifestName is the provenance sidecar inside <workspace>/shared. It is written only by the server
	// (a participant's file tools can read shared/ but never write it).
	PublishManifestName = "PROVENANCE.json"
	// DefaultPublishMaxBytes caps one published file. No existing config limit fits (chat upload and tool-output
	// limits have different meanings), so this is a conservative constant.
	DefaultPublishMaxBytes int64 = 25 << 20
	publishNameMax               = 200
)

// PublishedFile is one entry of the provenance manifest.
type PublishedFile struct {
	Name             string    `json:"name"`
	ConversationID   string    `json:"conversationId"`
	ParticipantID    string    `json:"participantId"`
	ParticipantLabel string    `json:"participantLabel,omitempty"`
	SourcePath       string    `json:"sourcePath"` // relative to the publisher's private workspace
	SHA256           string    `json:"sha256"`
	Size             int64     `json:"size"`
	PublishedAt      time.Time `json:"publishedAt"`
}

type publishManifest struct {
	Version int             `json:"version"`
	Files   []PublishedFile `json:"files"`
}

// PublishAuditEvent is what the publisher reports to the audit sink for every attempt.
type PublishAuditEvent struct {
	Action         string // publish_file | publish_file_refused
	Result         string // success | failure
	ConversationID string
	ParticipantID  string
	Message        string
	Detail         map[string]interface{}
}

// WorkspacePublisher copies files from a participant's private workspace into <workspace>/shared.
type WorkspacePublisher struct {
	WorkspaceBase string                            // agent.workspace_root_dir ("" = tmp/workspace)
	MaxBytes      int64                             // 0 = DefaultPublishMaxBytes
	Label         func(participantID string) string // optional display label for the manifest
	Audit         func(PublishAuditEvent)           // optional
	Now           func() time.Time                  // optional (tests)
}

// publishMu serialises manifest read-modify-write across publisher instances (tools are re-registered on config apply).
var publishMu sync.Mutex

// PublishRequest identifies the caller and the file to publish.
type PublishRequest struct {
	ConversationID string
	ProjectID      string
	ParticipantID  string
	Path           string // inside the participant's private workspace (relative paths resolve against it)
	Name           string // optional published name (single path segment); default = base name of Path
}

func (p *WorkspacePublisher) maxBytes() int64 {
	if p.MaxBytes > 0 {
		return p.MaxBytes
	}
	return DefaultPublishMaxBytes
}

func (p *WorkspacePublisher) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *WorkspacePublisher) audit(req PublishRequest, action, result, msg string, detail map[string]interface{}) {
	if p.Audit == nil {
		return
	}
	p.Audit(PublishAuditEvent{Action: action, Result: result, ConversationID: req.ConversationID,
		ParticipantID: req.ParticipantID, Message: msg, Detail: detail})
}

func (p *WorkspacePublisher) confinement(req PublishRequest) *fsConfinement {
	return &fsConfinement{WorkspaceBase: p.WorkspaceBase, ProjectID: req.ProjectID,
		ConversationID: req.ConversationID, ParticipantID: req.ParticipantID}
}

// validPublishedName accepts a single, non-hidden path segment that is not a denylisted file name.
func validPublishedName(name string) error {
	if name == "" || len(name) > publishNameMax {
		return errors.New("published name must be 1-200 characters")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return errors.New("published name must be a single file name (no path separators or control characters)")
		}
	}
	if name == "." || name == ".." || strings.HasPrefix(name, ".") {
		return errors.New("published name must not start with a dot")
	}
	if strings.EqualFold(name, PublishManifestName) {
		return errors.New("published name is reserved")
	}
	if deniedBaseName(name) {
		return errors.New("publishing this file name is blocked by policy (credentials/keys/databases)")
	}
	return nil
}

// Publish copies one regular file from the participant's private workspace to shared/ and records provenance.
func (p *WorkspacePublisher) Publish(req PublishRequest) (*PublishedFile, error) {
	pf, err := p.publish(req)
	if err != nil {
		p.audit(req, "publish_file_refused", "failure", "publish_file refused: "+err.Error(),
			map[string]interface{}{"path": req.Path, "name": req.Name, "error": err.Error()})
		return nil, err
	}
	p.audit(req, "publish_file", "success", "published "+pf.Name+" to the shared workspace",
		map[string]interface{}{"name": pf.Name, "source": pf.SourcePath, "sha256": pf.SHA256, "size": pf.Size})
	return pf, nil
}

func (p *WorkspacePublisher) publish(req PublishRequest) (*PublishedFile, error) {
	if strings.TrimSpace(req.ConversationID) == "" {
		return nil, errors.New("publish_file needs a conversation")
	}
	if project.SanitizeParticipantSegment(req.ParticipantID) == "" {
		return nil, errors.New("publish_file is only available to an AI participant with a private workspace")
	}
	conf := p.confinement(req)
	// write=true: the source must sit in a read-write root, i.e. the participant's private workspace.
	real, err := conf.resolve("publish_file", req.Path, true, false)
	if err != nil {
		return nil, err
	}
	rwReal, rerr := realPath(conf.rwRoot())
	if rerr != nil || !within(real, rwReal) {
		return nil, errors.New("only files inside your private workspace can be published")
	}
	fi, err := os.Lstat(real)
	if err != nil {
		return nil, fmt.Errorf("source file not found")
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("only regular files can be published")
	}
	if fi.Size() > p.maxBytes() {
		return nil, fmt.Errorf("file is %d bytes; the publish limit is %d bytes", fi.Size(), p.maxBytes())
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = filepath.Base(real)
	}
	if err := validPublishedName(name); err != nil {
		return nil, err
	}
	rel, _ := filepath.Rel(rwReal, real)

	_, shared := project.ParticipantWorkspaceRoots(p.WorkspaceBase, req.ProjectID, req.ConversationID, req.ParticipantID)
	shared = absPath(shared)

	publishMu.Lock()
	defer publishMu.Unlock()
	if err := os.MkdirAll(shared, 0o755); err != nil {
		return nil, fmt.Errorf("create shared directory: %w", err)
	}
	if st, err := os.Lstat(shared); err != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return nil, errors.New("shared directory is not a plain directory")
	}
	man, err := readPublishManifest(shared)
	if err != nil {
		return nil, err
	}
	dest := filepath.Join(shared, name)
	idx := -1
	for i, f := range man.Files {
		if f.Name == name {
			idx = i
		}
	}
	if st, err := os.Lstat(dest); err == nil {
		if !st.Mode().IsRegular() {
			return nil, errors.New("a non-file entry with this name already exists in shared/")
		}
		if idx < 0 {
			return nil, errors.New("shared/ already contains a file with this name that has no provenance; choose another name")
		}
	}
	if idx >= 0 && man.Files[idx].ParticipantID != req.ParticipantID {
		if _, err := os.Lstat(dest); err == nil {
			return nil, fmt.Errorf("shared/%s was published by another participant and cannot be overwritten; choose another name", name)
		}
	}

	// COPY (never move/symlink): stream the source into a temp file in shared/, hashing while copying.
	src, err := os.Open(real)
	if err != nil {
		return nil, errors.New("cannot open source file")
	}
	defer src.Close()
	tmp, err := os.CreateTemp(shared, ".publish-*")
	if err != nil {
		return nil, fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(tmpName) }
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(src, p.maxBytes()+1))
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("copy failed: %w", err)
	}
	if n > p.maxBytes() {
		cleanup()
		return nil, fmt.Errorf("file exceeds the publish limit of %d bytes", p.maxBytes())
	}
	if err := tmp.Chmod(0o644); err != nil {
		cleanup()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return nil, err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		_ = os.Remove(tmpName)
		return nil, fmt.Errorf("publish failed: %w", err)
	}
	entry := PublishedFile{
		Name: name, ConversationID: req.ConversationID, ParticipantID: req.ParticipantID,
		SourcePath: filepath.ToSlash(rel), SHA256: hex.EncodeToString(h.Sum(nil)), Size: n, PublishedAt: p.now(),
	}
	if p.Label != nil {
		entry.ParticipantLabel = p.Label(req.ParticipantID)
	}
	if idx >= 0 {
		man.Files[idx] = entry
	} else {
		man.Files = append(man.Files, entry)
	}
	if err := writePublishManifest(shared, man); err != nil {
		return nil, fmt.Errorf("record provenance: %w", err)
	}
	return &entry, nil
}

// List returns the provenance entries of the workspace's shared directory (files that are still present).
func (p *WorkspacePublisher) List(req PublishRequest) ([]PublishedFile, error) {
	_, shared := project.ParticipantWorkspaceRoots(p.WorkspaceBase, req.ProjectID, req.ConversationID, req.ParticipantID)
	if shared == "" {
		return nil, errors.New("publish_file is only available to an AI participant with a private workspace")
	}
	shared = absPath(shared)
	publishMu.Lock()
	defer publishMu.Unlock()
	man, err := readPublishManifest(shared)
	if err != nil {
		return nil, err
	}
	out := []PublishedFile{}
	for _, f := range man.Files {
		if st, err := os.Lstat(filepath.Join(shared, f.Name)); err == nil && st.Mode().IsRegular() {
			out = append(out, f)
		}
	}
	return out, nil
}

func readPublishManifest(shared string) (*publishManifest, error) {
	b, err := os.ReadFile(filepath.Join(shared, PublishManifestName))
	if os.IsNotExist(err) {
		return &publishManifest{Version: 1}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read provenance manifest: %w", err)
	}
	var m publishManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("provenance manifest is corrupt: %w", err)
	}
	return &m, nil
}

func writePublishManifest(shared string, m *publishManifest) error {
	m.Version = 1
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Name < m.Files[j].Name })
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(shared, ".manifest-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, filepath.Join(shared, PublishManifestName)); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}
