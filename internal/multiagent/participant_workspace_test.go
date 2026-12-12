package multiagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"veritysec/internal/mcp"
	"veritysec/internal/tooloutput"

	localbk "github.com/cloudwego/eino-ext/adk/backend/local"
	"github.com/cloudwego/eino/adk/filesystem"
)

type twoParticipants struct {
	wsBase, redBase string
	a, b            *confinedBackend
	confA, confB    *fsConfinement
}

func newTwoParticipants(t *testing.T, projectID string) *twoParticipants {
	t.Helper()
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tp := &twoParticipants{wsBase: filepath.Join(repo, "tmp", "workspace"), redBase: filepath.Join(repo, "tmp", "reduction")}
	loc, err := localbk.NewBackend(context.Background(), &localbk.Config{})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(pid string) (*fsConfinement, *confinedBackend) {
		c := &fsConfinement{WorkspaceBase: tp.wsBase, ProjectID: projectID, ConversationID: "conv1", ParticipantID: pid,
			SkillsDir: filepath.Join(repo, "skills"), ReductionBase: tp.redBase, UploadsBase: filepath.Join(repo, "chat_uploads")}
		for _, d := range []string{c.rwRoot(), tooloutput.ParticipantSessionRoot(tp.redBase, projectID, "conv1", pid)} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return c, newConfinedBackend(loc, c)
	}
	tp.confA, tp.a = mk("part-A")
	tp.confB, tp.b = mk("part-B")
	return tp
}

func TestParticipantsSameNameAndToolCallIDDoNotCollide(t *testing.T) {
	for _, projectID := range []string{"", "proj1"} {
		tp := newTwoParticipants(t, projectID)
		ctx := context.Background()
		for _, w := range []struct {
			b    *confinedBackend
			body string
		}{{tp.a, "from A"}, {tp.b, "from B"}} {
			if err := w.b.Write(ctx, &filesystem.WriteRequest{FilePath: "same.txt", Content: w.body}); err != nil {
				t.Fatal(err)
			}
		}
		ra, _ := os.ReadFile(filepath.Join(tp.confA.rwRoot(), "same.txt"))
		rb, _ := os.ReadFile(filepath.Join(tp.confB.rwRoot(), "same.txt"))
		if string(ra) != "from A" || string(rb) != "from B" || tp.confA.rwRoot() == tp.confB.rwRoot() {
			t.Fatalf("collision: A=%q B=%q", ra, rb)
		}
		// Same tool-call id spilled by both participants.
		pa, err := tooloutput.WriteTruncFile(tooloutput.SpillOpts{RootDir: tp.redBase, ProjectID: projectID, ConversationID: "conv1", ExecutionID: "call_1", ParticipantID: "part-A"}, "A output")
		if err != nil {
			t.Fatal(err)
		}
		pb, err := tooloutput.WriteTruncFile(tooloutput.SpillOpts{RootDir: tp.redBase, ProjectID: projectID, ConversationID: "conv1", ExecutionID: "call_1", ParticipantID: "part-B"}, "B output")
		if err != nil {
			t.Fatal(err)
		}
		if pa == pb {
			t.Fatal("spill paths collide")
		}
		if got, _ := os.ReadFile(pa); string(got) != "A output" {
			t.Fatalf("A spill overwritten: %q", got)
		}
		// Own pointer resolves; the peer's is refused by the file tools and by the pointer guard.
		if _, err := tp.a.Read(ctx, &filesystem.ReadRequest{FilePath: pa}); err != nil {
			t.Fatalf("A cannot read own spill: %v", err)
		}
		if _, err := tp.a.Read(ctx, &filesystem.ReadRequest{FilePath: pb}); err == nil {
			t.Fatal("A read B's spill")
		}
		rootA := tooloutput.ParticipantSessionRoot(tp.redBase, projectID, "conv1", "part-A")
		if !pointerTargetAllowed(pa, rootA) {
			t.Fatal("pointer guard refused own spill")
		}
		if pointerTargetAllowed(pb, rootA) {
			t.Fatal("pointer guard followed a peer's spill")
		}
		pointer := "<persisted-output>Full output saved to: " + pa + "</persisted-output>"
		if got := boundReadFileToolResult(pa, pointer, 12000, rootA); !strings.Contains(got, "A output") {
			t.Fatalf("own pointer not resolved: %q", got)
		}
		forged := "<persisted-output>Full output saved to: " + pb + "</persisted-output>"
		if got := boundReadFileToolResult(pa, forged, 12000, rootA); strings.Contains(got, "B output") {
			t.Fatalf("peer pointer resolved: %q", got)
		}
		// eino reduction roots (trunc/ and clear/) are per participant too.
		ra1 := participantReductionRootDir(tp.redBase, projectID, "conv1", "part-A")
		rb1 := participantReductionRootDir(tp.redBase, projectID, "conv1", "part-B")
		if ra1 == rb1 || ra1 != rootA {
			t.Fatalf("reduction roots: %s %s", ra1, rb1)
		}
	}
}

func TestParticipantCannotTouchPeerOrWorkspaceTopLevel(t *testing.T) {
	tp := newTwoParticipants(t, "")
	ctx := context.Background()
	ws := filepath.Dir(filepath.Dir(tp.confA.rwRoot())) // <ws>
	peerFile := filepath.Join(tp.confB.rwRoot(), "secret.txt")
	top := filepath.Join(ws, "top.txt")
	for p, body := range map[string]string{peerFile: "B-secret needle", top: "top needle"} {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	shared := filepath.Join(ws, "shared")
	if err := os.MkdirAll(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shared, "pub.txt"), []byte("public needle"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{peerFile, top} {
		if _, err := tp.a.Read(ctx, &filesystem.ReadRequest{FilePath: target}); err == nil {
			t.Errorf("read %s allowed", target)
		}
		if err := tp.a.Write(ctx, &filesystem.WriteRequest{FilePath: target, Content: "x"}); err == nil {
			t.Errorf("write %s allowed", target)
		}
		if err := tp.a.Edit(ctx, &filesystem.EditRequest{FilePath: target, OldString: "needle", NewString: "x"}); err == nil {
			t.Errorf("edit %s allowed", target)
		}
	}
	for _, dir := range []string{tp.confB.rwRoot(), ws, filepath.Dir(tp.confB.rwRoot())} {
		if _, err := tp.a.LsInfo(ctx, &filesystem.LsInfoRequest{Path: dir}); err == nil {
			t.Errorf("ls %s allowed", dir)
		}
		if _, err := tp.a.GlobInfo(ctx, &filesystem.GlobInfoRequest{Pattern: "*", Path: dir}); err == nil {
			t.Errorf("glob %s allowed", dir)
		}
		if _, err := tp.a.GrepRaw(ctx, &filesystem.GrepRequest{Pattern: "needle", Path: dir}); err == nil {
			t.Errorf("grep %s allowed", dir)
		}
	}
	// Relative traversal and symlinks into the peer directory are refused as well.
	if _, err := tp.a.Read(ctx, &filesystem.ReadRequest{FilePath: "../part-B/secret.txt"}); err == nil {
		t.Error("relative traversal into peer allowed")
	}
	if err := os.Symlink(tp.confB.rwRoot(), filepath.Join(tp.confA.rwRoot(), "peer")); err != nil {
		t.Fatal(err)
	}
	if _, err := tp.a.Read(ctx, &filesystem.ReadRequest{FilePath: "peer/secret.txt"}); err == nil {
		t.Error("symlink into peer allowed")
	}
	// shared/ is readable but not writable.
	if fc, err := tp.a.Read(ctx, &filesystem.ReadRequest{FilePath: filepath.Join(shared, "pub.txt")}); err != nil || !strings.Contains(fc.Content, "public needle") {
		t.Errorf("shared read: %v", err)
	}
	if _, err := tp.a.LsInfo(ctx, &filesystem.LsInfoRequest{Path: shared}); err != nil {
		t.Errorf("shared ls: %v", err)
	}
	if err := tp.a.Write(ctx, &filesystem.WriteRequest{FilePath: filepath.Join(shared, "x.txt"), Content: "x"}); err == nil {
		t.Error("shared write allowed")
	}
	if err := tp.a.Edit(ctx, &filesystem.EditRequest{FilePath: filepath.Join(shared, "pub.txt"), OldString: "public", NewString: "x"}); err == nil {
		t.Error("shared edit allowed")
	}
}

func TestNoParticipantKeepsLegacyLayout(t *testing.T) {
	conf := &fsConfinement{WorkspaceBase: "/w", ConversationID: "c9", ReductionBase: "/r"}
	if conf.rwRoot() != "/w/conversations/c9" {
		t.Fatalf("legacy workspace moved: %s", conf.rwRoot())
	}
	confP := &fsConfinement{WorkspaceBase: "/w", ProjectID: "p9", ConversationID: "c9", ReductionBase: "/r"}
	if confP.rwRoot() != "/w/projects/p9" {
		t.Fatalf("legacy project workspace moved: %s", confP.rwRoot())
	}
	if got := tooloutput.ParticipantSessionRoot("/r", "", "c9", ""); got != "/r/conversations/c9" {
		t.Fatalf("legacy reduction root moved: %s", got)
	}
	if got := participantReductionRootDir("/r", "p9", "c9", ""); got != "/r/projects/p9" {
		t.Fatalf("legacy eino reduction root moved: %s", got)
	}
	p, err := tooloutput.WriteTruncFile(tooloutput.SpillOpts{RootDir: t.TempDir(), ConversationID: "c9", ExecutionID: "e1"}, "x")
	if err != nil || !strings.HasSuffix(p, filepath.Join("conversations", "c9", "trunc", "e1")) {
		t.Fatalf("legacy spill path: %s %v", p, err)
	}
	roots := conf.roots()
	for _, r := range roots {
		if strings.Contains(r.path, "participants") {
			t.Fatalf("legacy roots mention participants: %v", roots)
		}
	}
	if len(roots) < 2 || roots[0].path != "/w/conversations/c9" || !roots[0].rw {
		t.Fatalf("legacy roots: %v", roots)
	}
	// MCP context: absent participant = "".
	if mcp.MCPParticipantIDFromContext(context.Background()) != "" || mcp.MCPParticipantIDFromContext(nil) != "" { //nolint:staticcheck
		t.Fatal("participant must default to empty")
	}
	if got := mcp.MCPParticipantIDFromContext(mcp.WithMCPParticipantID(context.Background(), " p1 ")); got != "p1" {
		t.Fatalf("ctx round trip: %q", got)
	}
}

type auditSink struct{ events []PublishAuditEvent }

func newPublisher(t *testing.T, tp *twoParticipants, sink *auditSink) *WorkspacePublisher {
	return &WorkspacePublisher{WorkspaceBase: tp.wsBase, MaxBytes: 64, Audit: func(e PublishAuditEvent) { sink.events = append(sink.events, e) },
		Label: func(pid string) string { return "label-" + pid }}
}

func TestPublishFileCopiesWithProvenanceAndRules(t *testing.T) {
	tp := newTwoParticipants(t, "")
	sink := &auditSink{}
	pub := newPublisher(t, tp, sink)
	reqA := PublishRequest{ConversationID: "conv1", ParticipantID: "part-A", Path: "report.txt"}
	reqB := PublishRequest{ConversationID: "conv1", ParticipantID: "part-B", Path: "report.txt"}
	if err := os.WriteFile(filepath.Join(tp.confA.rwRoot(), "report.txt"), []byte("A findings"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tp.confB.rwRoot(), "report.txt"), []byte("B findings"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := pub.Publish(reqA)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("A findings"))
	if f.Name != "report.txt" || f.SHA256 != hex.EncodeToString(sum[:]) || f.Size != 10 || f.ParticipantID != "part-A" || f.SourcePath != "report.txt" || f.ConversationID != "conv1" {
		t.Fatalf("provenance: %+v", f)
	}
	ws := filepath.Dir(filepath.Dir(tp.confA.rwRoot()))
	if b, _ := os.ReadFile(filepath.Join(ws, "shared", "report.txt")); string(b) != "A findings" {
		t.Fatalf("shared copy: %q", b)
	}
	if _, err := os.Stat(filepath.Join(tp.confA.rwRoot(), "report.txt")); err != nil {
		t.Fatal("original must stay (copy, not move)")
	}
	if fi, _ := os.Lstat(filepath.Join(ws, "shared", "report.txt")); fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("published file is a symlink")
	}
	var man publishManifest
	raw, err := os.ReadFile(filepath.Join(ws, "shared", PublishManifestName))
	if err != nil || json.Unmarshal(raw, &man) != nil || len(man.Files) != 1 || man.Files[0].ParticipantLabel != "label-part-A" {
		t.Fatalf("manifest: %s %v", raw, err)
	}
	// B reads it through its file tools, with provenance, but cannot modify it.
	ctx := context.Background()
	if _, err := tp.b.Read(ctx, &filesystem.ReadRequest{FilePath: filepath.Join(ws, "shared", "report.txt")}); err != nil {
		t.Fatalf("peer read shared: %v", err)
	}
	if _, err := tp.b.Read(ctx, &filesystem.ReadRequest{FilePath: filepath.Join(ws, "shared", PublishManifestName)}); err != nil {
		t.Fatalf("peer read manifest: %v", err)
	}
	// A different participant cannot overwrite; the same participant can re-publish.
	if _, err := pub.Publish(reqB); err == nil {
		t.Fatal("peer overwrote a published file")
	}
	if b, _ := os.ReadFile(filepath.Join(ws, "shared", "report.txt")); string(b) != "A findings" {
		t.Fatal("published file changed")
	}
	if err := os.WriteFile(filepath.Join(tp.confA.rwRoot(), "report.txt"), []byte("A v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if f2, err := pub.Publish(reqA); err != nil || f2.Size != 4 {
		t.Fatalf("re-publish: %v %+v", err, f2)
	}
	// B publishes under another name.
	reqB.Name = "b-report.txt"
	if _, err := pub.Publish(reqB); err != nil {
		t.Fatal(err)
	}
	if l, err := pub.List(reqB); err != nil || len(l) != 2 {
		t.Fatalf("list: %v %v", l, err)
	}
	// Refusals: outside own workspace (peer file, workspace top level, absolute outside, traversal), denylist, size cap, dir, bad names.
	refused := []PublishRequest{
		{ConversationID: "conv1", ParticipantID: "part-A", Path: filepath.Join(tp.confB.rwRoot(), "report.txt")},
		{ConversationID: "conv1", ParticipantID: "part-A", Path: filepath.Join(ws, "shared", "report.txt")},
		{ConversationID: "conv1", ParticipantID: "part-A", Path: "/etc/passwd"},
		{ConversationID: "conv1", ParticipantID: "part-A", Path: "../part-B/report.txt"},
		{ConversationID: "conv1", ParticipantID: "part-A", Path: "report.txt", Name: "../escape.txt"},
		{ConversationID: "conv1", ParticipantID: "part-A", Path: "report.txt", Name: "a/b.txt"},
		{ConversationID: "conv1", ParticipantID: "part-A", Path: "report.txt", Name: ".hidden"},
		{ConversationID: "conv1", ParticipantID: "part-A", Path: "report.txt", Name: PublishManifestName},
		{ConversationID: "conv1", ParticipantID: "part-A", Path: "report.txt", Name: "config.yaml"},
		{ConversationID: "conv1", ParticipantID: "", Path: "report.txt"},
	}
	for name, body := range map[string]string{"config.yaml": "k", "id.pem": "k", "big.bin": strings.Repeat("x", 65)} {
		if err := os.WriteFile(filepath.Join(tp.confA.rwRoot(), name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		refused = append(refused, PublishRequest{ConversationID: "conv1", ParticipantID: "part-A", Path: name})
	}
	if err := os.MkdirAll(filepath.Join(tp.confA.rwRoot(), "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	refused = append(refused, PublishRequest{ConversationID: "conv1", ParticipantID: "part-A", Path: "dir"})
	if err := os.Symlink("/etc/passwd", filepath.Join(tp.confA.rwRoot(), "lnk")); err != nil {
		t.Fatal(err)
	}
	refused = append(refused, PublishRequest{ConversationID: "conv1", ParticipantID: "part-A", Path: "lnk"})
	for i, r := range refused {
		if _, err := pub.Publish(r); err == nil {
			t.Errorf("refusal case %d (%+v) was published", i, r)
		}
	}
	entries, _ := os.ReadDir(filepath.Join(ws, "shared"))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Errorf("leftover temp file %s", e.Name())
		}
	}
	// Audit: every attempt is recorded, successes and refusals.
	var ok, fail int
	for _, e := range sink.events {
		switch {
		case e.Action == "publish_file" && e.Result == "success" && e.Detail["sha256"] != "" && e.ConversationID == "conv1":
			ok++
		case e.Action == "publish_file_refused" && e.Result == "failure":
			fail++
		}
	}
	if ok != 3 || fail != len(refused)+1 {
		t.Fatalf("audit events ok=%d fail=%d (want 3 / %d)", ok, fail, len(refused)+1)
	}
}

func TestPublishFileProjectBoundSharesAcrossProject(t *testing.T) {
	tp := newTwoParticipants(t, "proj1")
	sink := &auditSink{}
	pub := newPublisher(t, tp, sink)
	if err := os.WriteFile(filepath.Join(tp.confA.rwRoot(), "x.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := pub.Publish(PublishRequest{ConversationID: "conv1", ProjectID: "proj1", ParticipantID: "part-A", Path: "x.txt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(tp.wsBase, "projects", "proj1", "shared", "x.txt")); err != nil {
		t.Fatal(err)
	}
}
