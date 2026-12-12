package multiagent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"veritysec/internal/project"
	"veritysec/internal/tooloutput"

	localbk "github.com/cloudwego/eino-ext/adk/backend/local"
	"github.com/cloudwego/eino/adk/filesystem"
	"go.uber.org/zap"
)

// fsConfinement describes where the model-facing file tools (ls, read_file, write_file,
// edit_file, glob, grep) may operate. It is the enforcement point: the eino-ext local backend
// has no root of its own.
//
// NOTE: the `execute` shell tool cannot be path-confined (a shell can open any path), which is
// why it is refused when container_runtime=docker. Do not treat this decorator as a shell sandbox.
type fsConfinement struct {
	WorkspaceBase  string // agent.workspace_root_dir ("" = tmp/workspace)
	ProjectID      string
	ConversationID string
	ParticipantID  string // optional; "" = plain session workspace
	SkillsDir      string // read-only
	ReductionBase  string // reduction_root_dir ("" = tooloutput default); only this session's (participant's) subtree is readable
	UploadsBase    string // chat_uploads directory; only <date>/<this conversation> is readable ("" = cwd/chat_uploads)
	Logger         *zap.Logger
}

type confRoot struct {
	path string
	rw   bool
}

func absPath(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return filepath.Clean(p)
}

// rwRoot is the absolute read-write root.
func (c *fsConfinement) rwRoot() string {
	rw, _ := project.ParticipantWorkspaceRoots(c.WorkspaceBase, c.ProjectID, c.ConversationID, c.ParticipantID)
	return absPath(rw)
}

func (c *fsConfinement) roots() []confRoot {
	rw, ro := project.ParticipantWorkspaceRoots(c.WorkspaceBase, c.ProjectID, c.ConversationID, c.ParticipantID)
	out := []confRoot{{absPath(rw), true}}
	if ro != "" {
		out = append(out, confRoot{absPath(ro), false})
	}
	if s := strings.TrimSpace(c.SkillsDir); s != "" {
		out = append(out, confRoot{absPath(s), false})
	}
	out = append(out, confRoot{absPath(tooloutput.ParticipantSessionRoot(c.ReductionBase, c.ProjectID, c.ConversationID, c.ParticipantID)), false})
	if conv := strings.TrimSpace(c.ConversationID); conv != "" {
		base := strings.TrimSpace(c.UploadsBase)
		if base == "" {
			base = "chat_uploads"
		}
		dir := strings.ReplaceAll(conv, string(filepath.Separator), "_")
		if matches, err := filepath.Glob(filepath.Join(absPath(base), "*", dir)); err == nil {
			for _, m := range matches {
				out = append(out, confRoot{m, false})
			}
		}
	}
	return out
}

// realPath resolves symlinks on the longest existing prefix of p (following dangling links too)
// and re-appends the not-yet-existing tail.
func realPath(p string) (string, error) {
	cur := filepath.Clean(p)
	var tail []string
	for hops := 0; hops < 64; {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(append([]string{r}, tail...)...), nil
		} else if !os.IsNotExist(err) {
			return "", err
		}
		if fi, err := os.Lstat(cur); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			target, rerr := os.Readlink(cur)
			if rerr != nil {
				return "", rerr
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(cur), target)
			}
			cur = filepath.Clean(target)
			hops++
			continue
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cur, nil
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
	}
	return "", fmt.Errorf("too many symbolic links")
}

func within(p, root string) bool {
	return p == root || strings.HasPrefix(p, root+string(filepath.Separator))
}

// deniedBaseName is the defence-in-depth denylist applied even inside allowed roots.
func deniedBaseName(name string) bool {
	n := strings.ToLower(name)
	switch n {
	case "config.yaml", "config.yaml.backup", ".env":
		return true
	}
	if strings.HasPrefix(n, ".env") || strings.HasPrefix(n, "id_rsa") || strings.HasPrefix(n, "config.yaml.") {
		return true
	}
	for _, suf := range []string{".env", ".pem", ".key", ".db", ".db-wal", ".db-shm"} {
		if strings.HasSuffix(n, suf) {
			return true
		}
	}
	return false
}

type confinedError struct{ msg string }

func (e *confinedError) Error() string { return e.msg }

// resolve validates reqPath and returns the real (symlink-free) path to hand to the inner backend.
func (c *fsConfinement) resolve(tool, reqPath string, write, emptyIsWorkspace bool) (string, error) {
	rw := c.rwRoot()
	deny := func(kind, msg string) (string, error) {
		if c.Logger != nil {
			c.Logger.Warn("filesystem tool path denied",
				zap.String("tool", tool), zap.String("reason", kind),
				zap.String("path", filepath.Clean(strings.Map(func(r rune) rune {
					if r < 0x20 || r == 0x7f {
						return '?'
					}
					return r
				}, reqPath))),
				zap.String("conversationId", c.ConversationID))
		}
		return "", &confinedError{msg}
	}
	outside := fmt.Sprintf("path is outside this conversation's workspace; use the workspace directory %s", rw)
	p := strings.TrimSpace(reqPath)
	if p == "" {
		if !emptyIsWorkspace {
			return deny("empty", "a path is required; use the workspace directory "+rw)
		}
		p = rw
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return deny("control_char", "invalid path (control characters are not allowed)")
		}
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(rw, p)
	}
	p = filepath.Clean(p)
	real, err := realPath(p)
	if err != nil {
		return deny("resolve_error", outside)
	}
	var hit *confRoot
	for _, r := range c.roots() {
		rr, rerr := realPath(r.path)
		if rerr != nil {
			continue
		}
		if within(real, rr) {
			r := confRoot{rr, r.rw}
			hit = &r
			break
		}
	}
	if hit == nil {
		return deny("outside_roots", outside)
	}
	if deniedBaseName(filepath.Base(real)) || deniedBaseName(filepath.Base(p)) {
		return deny("denylist", "access to this file is blocked by policy (credentials/keys/databases)")
	}
	if write && !hit.rw {
		return deny("read_only_root", "this location is read-only; write files under the workspace directory "+rw)
	}
	// Re-check immediately before use to narrow the symlink swap window.
	if again, aerr := realPath(p); aerr != nil || again != real {
		return deny("changed_during_check", outside)
	}
	return real, nil
}

// confinedBackend decorates a filesystem.Backend so every operation is path-confined.
type confinedBackend struct {
	inner filesystem.Backend
	conf  *fsConfinement
}

var (
	_ filesystem.Backend          = (*confinedBackend)(nil)
	_ filesystem.MultiModalReader = (*confinedBackend)(nil)
)

func newConfinedBackend(inner filesystem.Backend, conf *fsConfinement) *confinedBackend {
	return &confinedBackend{inner: inner, conf: conf}
}

func (b *confinedBackend) LsInfo(ctx context.Context, req *filesystem.LsInfoRequest) ([]filesystem.FileInfo, error) {
	if req == nil {
		return nil, fmt.Errorf("nil request")
	}
	real, err := b.conf.resolve("ls", req.Path, false, true)
	if err != nil {
		return nil, err
	}
	cp := *req
	cp.Path = real
	res, err := b.inner.LsInfo(ctx, &cp)
	return filterDenied(res), err
}

func filterDenied(in []filesystem.FileInfo) []filesystem.FileInfo {
	var out []filesystem.FileInfo
	for _, f := range in {
		if !deniedBaseName(filepath.Base(f.Path)) {
			out = append(out, f)
		}
	}
	return out
}

func (b *confinedBackend) Read(ctx context.Context, req *filesystem.ReadRequest) (*filesystem.FileContent, error) {
	if req == nil {
		return nil, fmt.Errorf("nil request")
	}
	real, err := b.conf.resolve("read_file", req.FilePath, false, false)
	if err != nil {
		return nil, err
	}
	cp := *req
	cp.FilePath = real
	return b.inner.Read(ctx, &cp)
}

func (b *confinedBackend) MultiModalRead(ctx context.Context, req *filesystem.MultiModalReadRequest) (*filesystem.MultiFileContent, error) {
	if req == nil {
		return nil, fmt.Errorf("nil request")
	}
	real, err := b.conf.resolve("read_file", req.FilePath, false, false)
	if err != nil {
		return nil, err
	}
	cp := *req
	cp.FilePath = real
	if mm, ok := b.inner.(filesystem.MultiModalReader); ok {
		return mm.MultiModalRead(ctx, &cp)
	}
	fc, err := b.inner.Read(ctx, &cp.ReadRequest)
	if err != nil {
		return nil, err
	}
	return &filesystem.MultiFileContent{FileContent: fc}, nil
}

func (b *confinedBackend) GrepRaw(ctx context.Context, req *filesystem.GrepRequest) ([]filesystem.GrepMatch, error) {
	if req == nil {
		return nil, fmt.Errorf("nil request")
	}
	real, err := b.conf.resolve("grep", req.Path, false, true)
	if err != nil {
		return nil, err
	}
	cp := *req
	cp.Path = real
	res, err := b.inner.GrepRaw(ctx, &cp)
	var out []filesystem.GrepMatch
	for _, m := range res {
		if deniedBaseName(filepath.Base(m.Path)) {
			continue
		}
		out = append(out, m)
	}
	return out, err
}

func (b *confinedBackend) GlobInfo(ctx context.Context, req *filesystem.GlobInfoRequest) ([]filesystem.FileInfo, error) {
	if req == nil {
		return nil, fmt.Errorf("nil request")
	}
	real, err := b.conf.resolve("glob", req.Path, false, true)
	if err != nil {
		return nil, err
	}
	cp := *req
	cp.Path = real
	res, err := b.inner.GlobInfo(ctx, &cp)
	return filterDenied(res), err
}

func (b *confinedBackend) Write(ctx context.Context, req *filesystem.WriteRequest) error {
	if req == nil {
		return fmt.Errorf("nil request")
	}
	real, err := b.conf.resolve("write_file", req.FilePath, true, false)
	if err != nil {
		return err
	}
	cp := *req
	cp.FilePath = real
	return b.inner.Write(ctx, &cp)
}

func (b *confinedBackend) Edit(ctx context.Context, req *filesystem.EditRequest) error {
	if req == nil {
		return fmt.Errorf("nil request")
	}
	real, err := b.conf.resolve("edit_file", req.FilePath, true, false)
	if err != nil {
		return err
	}
	cp := *req
	cp.FilePath = real
	return b.inner.Edit(ctx, &cp)
}

// confineAgenticFS wraps the raw local backend for model-facing file tools. The raw backend must
// still be used for internal consumers (reduction middleware, plantask, skill loader) whose paths
// are not model-controlled. Returns nil when loc is nil.
func confineAgenticFS(loc *localbk.Local, appWorkspaceBase, skillsDir, reductionBase, conversationID, projectID, participantID string, logger *zap.Logger) filesystem.Backend {
	if loc == nil {
		return nil
	}
	uploads := ""
	if cwd, err := os.Getwd(); err == nil {
		uploads = filepath.Join(cwd, "chat_uploads")
	}
	return newConfinedBackend(loc, &fsConfinement{
		WorkspaceBase:  appWorkspaceBase,
		ProjectID:      projectID,
		ConversationID: conversationID,
		ParticipantID:  participantID,
		SkillsDir:      skillsDir,
		ReductionBase:  reductionBase,
		UploadsBase:    uploads,
		Logger:         logger,
	})
}
