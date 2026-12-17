package multiagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"veritysec/internal/project"
	"veritysec/internal/tooloutput"

	localbk "github.com/cloudwego/eino-ext/adk/backend/local"
	"github.com/cloudwego/eino/adk/filesystem"
)

type confEnv struct {
	repo, wsBase, skills, redBase, uploads string
	ws, redRoot, upload                    string
	b                                      *confinedBackend
}

func newConfEnv(t *testing.T, projectID, participant string) *confEnv {
	t.Helper()
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &confEnv{repo: repo, wsBase: filepath.Join(repo, "tmp", "workspace"), skills: filepath.Join(repo, "skills"),
		redBase: filepath.Join(repo, "tmp", "reduction"), uploads: filepath.Join(repo, "chat_uploads")}
	conf := &fsConfinement{WorkspaceBase: e.wsBase, ProjectID: projectID, ConversationID: "conv1", ParticipantID: participant,
		SkillsDir: e.skills, ReductionBase: e.redBase, UploadsBase: e.uploads}
	e.ws = conf.rwRoot()
	e.redRoot = tooloutput.ParticipantSessionRoot(e.redBase, projectID, "conv1", participant)
	e.upload = filepath.Join(e.uploads, "2026-01-02", "conv1")
	for _, d := range []string{e.ws, e.skills, e.redRoot, e.upload, filepath.Join(repo, "data"),
		filepath.Join(e.wsBase, "conversations", "other"), filepath.Join(e.wsBase, "projects", "otherproj"),
		filepath.Join(e.uploads, "2026-01-02", "otherconv")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	loc, err := localbk.NewBackend(context.Background(), &localbk.Config{})
	if err != nil {
		t.Fatal(err)
	}
	e.b = newConfinedBackend(loc, conf)
	return e
}

func (e *confEnv) put(t *testing.T, p, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfinedBackendAllowed(t *testing.T) {
	e := newConfEnv(t, "", "")
	ctx := context.Background()
	if err := e.b.Write(ctx, &filesystem.WriteRequest{FilePath: "notes/a.txt", Content: "hello needle\nworld\n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(e.ws, "notes", "a.txt")); err != nil {
		t.Fatalf("relative write not in workspace: %v", err)
	}
	if err := e.b.Edit(ctx, &filesystem.EditRequest{FilePath: filepath.Join(e.ws, "notes/a.txt"), OldString: "world", NewString: "there"}); err != nil {
		t.Fatal(err)
	}
	fc, err := e.b.Read(ctx, &filesystem.ReadRequest{FilePath: "notes/a.txt"})
	if err != nil || !strings.Contains(fc.Content, "there") {
		t.Fatalf("read: %v %v", fc, err)
	}
	if g, err := e.b.GlobInfo(ctx, &filesystem.GlobInfoRequest{Pattern: "**/*.txt"}); err != nil || len(g) != 1 {
		t.Fatalf("glob: %v %v", g, err)
	}
	if m, err := e.b.GrepRaw(ctx, &filesystem.GrepRequest{Pattern: "needle", Path: e.ws}); err != nil {
		if _, lerr := os.Stat("/usr/bin/rg"); lerr == nil {
			t.Fatalf("grep: %v", err)
		}
	} else if len(m) != 1 {
		t.Fatalf("grep matches: %v", m)
	}
	if l, err := e.b.LsInfo(ctx, &filesystem.LsInfoRequest{Path: ""}); err != nil || len(l) != 1 {
		t.Fatalf("ls: %v %v", l, err)
	}
	e.put(t, filepath.Join(e.skills, "s", "SKILL.md"), "skill")
	e.put(t, filepath.Join(e.redRoot, "trunc", "x1"), "spilled")
	e.put(t, filepath.Join(e.upload, "up.txt"), "upload")
	for _, p := range []string{filepath.Join(e.skills, "s", "SKILL.md"), filepath.Join(e.redRoot, "trunc", "x1"), filepath.Join(e.upload, "up.txt")} {
		if _, err := e.b.Read(ctx, &filesystem.ReadRequest{FilePath: p}); err != nil {
			t.Fatalf("read-only root read %s: %v", p, err)
		}
	}
}

func TestConfinedBackendDenied(t *testing.T) {
	e := newConfEnv(t, "", "")
	ctx := context.Background()
	cfg := e.put(t, filepath.Join(e.repo, "config.yaml"), "secret")
	db := e.put(t, filepath.Join(e.repo, "data", "veritysec.db"), "db")
	otherConv := e.put(t, filepath.Join(e.wsBase, "conversations", "other", "f.txt"), "x")
	otherProj := e.put(t, filepath.Join(e.wsBase, "projects", "otherproj", "f.txt"), "x")
	otherUp := e.put(t, filepath.Join(e.uploads, "2026-01-02", "otherconv", "f.txt"), "x")
	outside := e.put(t, filepath.Join(e.repo, "outside.txt"), "x")
	if err := os.Symlink(outside, filepath.Join(e.ws, "link_out")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(cfg, filepath.Join(e.ws, "link_cfg")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(e.repo, filepath.Join(e.ws, "dir_out")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(e.repo, "newfile"), filepath.Join(e.ws, "dangling")); err != nil {
		t.Fatal(err)
	}
	e.put(t, filepath.Join(e.ws, "config.yaml"), "x")
	e.put(t, filepath.Join(e.ws, "x.env"), "x")
	e.put(t, filepath.Join(e.ws, "k.pem"), "x")
	e.put(t, filepath.Join(e.skills, "s.md"), "x")

	cases := []struct {
		name, path string
		write      bool
	}{
		{"dotdot", "../../etc/passwd", false},
		{"dotdot write", "../../x", true},
		{"abs etc", "/etc/passwd", false},
		{"abs etc write", "/etc/cs-test", true},
		{"config", cfg, false},
		{"db", db, false},
		{"other conv", otherConv, false},
		{"other conv write", otherConv, true},
		{"other proj", otherProj, false},
		{"other upload", otherUp, false},
		{"symlink out", "link_out", false},
		{"symlink out write", "link_out", true},
		{"symlink cfg", "link_cfg", false},
		{"symlink dir", "dir_out/outside.txt", false},
		{"dangling write", "dangling", true},
		{"skills write", filepath.Join(e.skills, "s.md"), true},
		{"skills new write", filepath.Join(e.skills, "n.md"), true},
		{"reduction write", filepath.Join(e.redRoot, "n"), true},
		{"upload write", filepath.Join(e.upload, "n"), true},
		{"deny config in ws", "config.yaml", false},
		{"deny config in ws w", "config.yaml", true},
		{"deny env", "x.env", false},
		{"deny pem", "k.pem", false},
		{"deny pem write", "sub/new.key", true},
		{"nul", "a\x00b", false},
		{"nul write", "a\x00b", true},
		{"empty read", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var err error
			if c.write {
				err = e.b.Write(ctx, &filesystem.WriteRequest{FilePath: c.path, Content: "pwn"})
			} else {
				_, err = e.b.Read(ctx, &filesystem.ReadRequest{FilePath: c.path})
			}
			if err == nil {
				t.Fatalf("expected denial for %q", c.path)
			}
			if _, ok := err.(*confinedError); !ok {
				t.Fatalf("expected confinedError, got %v", err)
			}
		})
	}
	if _, err := os.Stat("/etc/cs-test"); err == nil {
		t.Fatal("write escaped")
	}
	if _, err := os.Stat(filepath.Join(e.repo, "newfile")); err == nil {
		t.Fatal("dangling symlink write escaped")
	}
	if err := e.b.Edit(ctx, &filesystem.EditRequest{FilePath: outside, OldString: "x", NewString: "y"}); err == nil {
		t.Fatal("edit outside allowed")
	}

	// glob / grep / ls with outside roots
	for _, p := range []string{"/etc", e.repo, filepath.Join(e.wsBase, "conversations", "other"), "../..", "dir_out"} {
		if _, err := e.b.GlobInfo(ctx, &filesystem.GlobInfoRequest{Pattern: "**", Path: p}); err == nil {
			t.Fatalf("glob %q allowed", p)
		}
		if _, err := e.b.GrepRaw(ctx, &filesystem.GrepRequest{Pattern: "x", Path: p}); err == nil {
			t.Fatalf("grep %q allowed", p)
		}
		if _, err := e.b.LsInfo(ctx, &filesystem.LsInfoRequest{Path: p}); err == nil {
			t.Fatalf("ls %q allowed", p)
		}
	}
	// recursive search from the workspace must not traverse the symlinked directory or leak denylisted names.
	g, _ := e.b.GlobInfo(ctx, &filesystem.GlobInfoRequest{Pattern: "**/*"})
	for _, f := range g {
		if strings.Contains(f.Path, "outside.txt") || deniedBaseName(filepath.Base(f.Path)) {
			t.Fatalf("glob leaked %q", f.Path)
		}
	}
	if m, err := e.b.GrepRaw(ctx, &filesystem.GrepRequest{Pattern: "secret|pwn|x", Path: e.ws}); err == nil {
		for _, x := range m {
			if strings.Contains(x.Path, "outside.txt") || strings.Contains(x.Path, "veritysec") || deniedBaseName(filepath.Base(x.Path)) {
				t.Fatalf("grep leaked %v", x)
			}
		}
	}
	l, _ := e.b.LsInfo(ctx, &filesystem.LsInfoRequest{Path: e.ws})
	for _, f := range l {
		if deniedBaseName(f.Path) {
			t.Fatalf("ls leaked %q", f.Path)
		}
	}
}

func TestConfinedBackendParticipant(t *testing.T) {
	e := newConfEnv(t, "p1", "Bob/../x")
	ctx := context.Background()
	if !strings.HasSuffix(e.ws, filepath.Join("projects", "p1", "participants", "Bob-..-x")) {
		t.Fatalf("unexpected rw root %s", e.ws)
	}
	shared := filepath.Join(e.wsBase, "projects", "p1", "shared")
	e.put(t, filepath.Join(shared, "s.txt"), "shared")
	peer := e.put(t, filepath.Join(e.wsBase, "projects", "p1", "participants", "alice", "a.txt"), "alice")
	top := e.put(t, filepath.Join(e.wsBase, "projects", "p1", "top.txt"), "top")
	if err := e.b.Write(ctx, &filesystem.WriteRequest{FilePath: "mine.txt", Content: "m"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.b.Read(ctx, &filesystem.ReadRequest{FilePath: filepath.Join(shared, "s.txt")}); err != nil {
		t.Fatalf("shared read: %v", err)
	}
	if err := e.b.Write(ctx, &filesystem.WriteRequest{FilePath: filepath.Join(shared, "n.txt"), Content: "x"}); err == nil {
		t.Fatal("shared must be read-only")
	}
	for _, p := range []string{peer, top} {
		if _, err := e.b.Read(ctx, &filesystem.ReadRequest{FilePath: p}); err == nil {
			t.Fatalf("read %s allowed", p)
		}
	}
	if project.SanitizeParticipantSegment("") != "" {
		t.Fatal("empty pid must stay empty")
	}
}

func TestConfinedBackendReadFilePointerRegression(t *testing.T) {
	e := newConfEnv(t, "", "")
	ctx := context.Background()
	real := e.put(t, filepath.Join(e.redRoot, "trunc", "real"), strings.Repeat("22/tcp open ssh\n", 3000))
	outer := e.put(t, filepath.Join(e.redRoot, "clear", "c1"), "<persisted-output>Full output saved to: "+real+"</persisted-output>")
	pointer := "<persisted-output>Tool result saved to: " + outer + "\nUse read_file to view</persisted-output>"
	fc, err := e.b.Read(ctx, &filesystem.ReadRequest{FilePath: outer})
	if err != nil {
		t.Fatal(err)
	}
	_ = fc
	got := boundReadFileToolResult(outer, pointer, 12000, e.redRoot)
	if strings.Contains(got, "<persisted-output>") || !strings.Contains(got, "22/tcp open ssh") || len(got) > 12000 {
		t.Fatalf("pointer not resolved through confined session: %.200q", got)
	}
}

func TestConfinedBackendLegacyRootsAfterProjectBinding(t *testing.T) {
	e := newConfEnv(t, "project-1", "part-A")
	ctx := context.Background()

	legacyWS := filepath.Join(e.wsBase, "conversations", "conv1", "participants", "part-A")
	peerWS := filepath.Join(e.wsBase, "conversations", "conv1", "participants", "part-B")
	legacyRed := tooloutput.ParticipantSessionRoot(e.redBase, "", "conv1", "part-A")
	peerRed := tooloutput.ParticipantSessionRoot(e.redBase, "", "conv1", "part-B")
	ownWSFile := e.put(t, filepath.Join(legacyWS, "notes.txt"), "legacy workspace")
	ownRedFile := e.put(t, filepath.Join(legacyRed, "trunc", "old"), "legacy reduction")
	peerWSFile := e.put(t, filepath.Join(peerWS, "secret.txt"), "peer workspace")
	peerRedFile := e.put(t, filepath.Join(peerRed, "trunc", "secret"), "peer reduction")

	for _, path := range []string{ownWSFile, ownRedFile} {
		if _, err := e.b.Read(ctx, &filesystem.ReadRequest{FilePath: path}); err != nil {
			t.Fatalf("legacy own file %s unreadable: %v", path, err)
		}
	}
	for _, path := range []string{peerWSFile, peerRedFile} {
		if _, err := e.b.Read(ctx, &filesystem.ReadRequest{FilePath: path}); err == nil {
			t.Fatalf("legacy peer file %s readable", path)
		}
	}
	if err := e.b.Write(ctx, &filesystem.WriteRequest{FilePath: filepath.Join(legacyRed, "trunc", "new"), Content: "x"}); err == nil {
		t.Fatal("legacy reduction root must stay read-only")
	}
}

func TestConfinedBackendConversationArtifactsAndPathRecovery(t *testing.T) {
	e := newConfEnv(t, "project-1", "part-A")
	ctx := context.Background()
	artBase := filepath.Join(e.repo, "data", "conversation_artifacts")
	e.b.conf.ConversationArtifactsBase = artBase

	snapshot := e.put(t, filepath.Join(artBase, "conv1", "summarization", "snapshots", "snap.json"), "snapshot")
	otherSnapshot := e.put(t, filepath.Join(artBase, "conv2", "summarization", "snapshots", "snap.json"), "other")
	if _, err := e.b.Read(ctx, &filesystem.ReadRequest{FilePath: snapshot}); err != nil {
		t.Fatalf("snapshot absolute read failed: %v", err)
	}
	if _, err := e.b.Read(ctx, &filesystem.ReadRequest{FilePath: "data/conversation_artifacts/conv1/summarization/snapshots/snap.json"}); err != nil {
		t.Fatalf("snapshot relative read failed: %v", err)
	}
	if _, err := e.b.Read(ctx, &filesystem.ReadRequest{FilePath: otherSnapshot}); err == nil {
		t.Fatal("other conversation snapshot readable")
	}
	if err := e.b.Write(ctx, &filesystem.WriteRequest{FilePath: filepath.Join(artBase, "conv1", "summarization", "new"), Content: "x"}); err == nil {
		t.Fatal("conversation artifacts root must stay read-only")
	}

	correctRed := e.put(t, filepath.Join(e.redBase, "projects", "project-1", "participants", "part-A", "trunc", "scan"), "scan output")
	wrongRed := filepath.Join(e.ws, "tmp", "reduction", "projects", "project-1", "participants", "part-A", "trunc", "scan")
	if _, err := os.Stat(wrongRed); err == nil {
		t.Fatal("malformed path unexpectedly exists")
	}
	fc, err := e.b.Read(ctx, &filesystem.ReadRequest{FilePath: wrongRed})
	if err != nil || fc.Content != "scan output" || !strings.Contains(correctRed, "trunc/scan") {
		t.Fatalf("workspace-prefixed reduction path not recovered: content=%v err=%v", fc, err)
	}

	correctSnap := snapshot
	wrongSnap := filepath.Join(e.ws, "data", "conversation_artifacts", "conv1", "summarization", "snapshots", "snap.json")
	fc, err = e.b.Read(ctx, &filesystem.ReadRequest{FilePath: wrongSnap})
	if err != nil || fc.Content != "snapshot" || correctSnap == "" {
		t.Fatalf("workspace-prefixed snapshot path not recovered: content=%v err=%v", fc, err)
	}
}

func TestPointerGuardAcceptsCurrentAndLegacyParticipantRoots(t *testing.T) {
	root := t.TempDir()
	current := tooloutput.ParticipantSessionRoot(root, "project-1", "conv1", "part-A")
	legacy := tooloutput.ParticipantSessionRoot(root, "", "conv1", "part-A")
	peer := tooloutput.ParticipantSessionRoot(root, "", "conv1", "part-B")
	ownCurrent := filepath.Join(current, "trunc", "a")
	ownLegacy := filepath.Join(legacy, "trunc", "b")
	peerLegacy := filepath.Join(peer, "trunc", "c")
	for _, path := range []string{ownCurrent, ownLegacy, peerLegacy} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	allowed := tooloutput.ParticipantSessionRoots(root, "project-1", "conv1", "part-A")
	if !pointerTargetAllowed(ownCurrent, allowed...) {
		t.Fatal("current root target refused")
	}
	if !pointerTargetAllowed(ownLegacy, allowed...) {
		t.Fatal("legacy own root target refused")
	}
	if pointerTargetAllowed(peerLegacy, allowed...) {
		t.Fatal("legacy peer root target allowed")
	}
}
