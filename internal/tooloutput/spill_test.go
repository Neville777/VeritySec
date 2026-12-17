package tooloutput

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoundWithSpillWritesFullFile(t *testing.T) {
	root := t.TempDir()
	full := strings.Repeat("A", 2000) + "TAIL"
	out := BoundWithSpill(full, 512, SpillOpts{
		RootDir:        root,
		ConversationID: "conv-1",
		ExecutionID:    "exec-1",
	})
	if len(out) > 512 {
		t.Fatalf("bounded output exceeds max: %d", len(out))
	}
	if !strings.Contains(out, "<persisted-output>") {
		t.Fatalf("expected persisted-output notice: %q", out)
	}
	path := filepath.Join(root, "conversations", "conv-1", "trunc", "exec-1")
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, abs) {
		t.Fatalf("expected absolute path %q in notice: %q", abs, out)
	}
	got, err := os.ReadFile(abs)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != full {
		t.Fatalf("spilled content mismatch: got %d want %d", len(got), len(full))
	}
}

func TestTeeThenFormatPersistedFromFile(t *testing.T) {
	root := t.TempDir()
	tee := NewTee(SpillOpts{RootDir: root, ConversationID: "c", ExecutionID: "e"})
	full := strings.Repeat("xy", 100)
	if _, err := tee.Write([]byte(full)); err != nil {
		t.Fatal(err)
	}
	if err := tee.Close(); err != nil {
		t.Fatal(err)
	}
	notice := FormatPersistedFromFile(tee.Path(), len(full), 512)
	if len(notice) > 512 {
		t.Fatalf("notice too long: %d", len(notice))
	}
	if !strings.Contains(notice, tee.Path()) {
		t.Fatalf("missing path in notice: %q", notice)
	}
}

func TestSpillIsPerParticipantAndLegacyLayoutUnchanged(t *testing.T) {
	root := t.TempDir()
	for _, proj := range []string{"", "p1"} {
		base := SpillOpts{RootDir: root, ProjectID: proj, ConversationID: "c", ExecutionID: "call_1"}
		paths := map[string]string{}
		for _, pid := range []string{"", "A", "B"} {
			o := base
			o.ParticipantID = pid
			// WriteTruncFile (summary path) and the streaming Tee (exec path) must agree.
			p, err := WriteTruncFile(o, "via-"+pid)
			if err != nil {
				t.Fatal(err)
			}
			tee := NewTee(o)
			_, _ = tee.Write([]byte("tee-" + pid))
			if err := tee.Close(); err != nil {
				t.Fatal(err)
			}
			if tee.Path() != p {
				t.Fatalf("tee and truncfile disagree: %s vs %s", tee.Path(), p)
			}
			paths[pid] = p
		}
		wantLegacy := filepath.Join(SessionRoot(root, proj, "c"), "trunc", "call_1")
		if abs, _ := filepath.Abs(wantLegacy); paths[""] != abs {
			t.Fatalf("legacy path moved: %s want %s", paths[""], abs)
		}
		for _, pid := range []string{"A", "B"} {
			want, _ := filepath.Abs(filepath.Join(SessionRoot(root, proj, "c"), "participants", pid, "trunc", "call_1"))
			if paths[pid] != want {
				t.Fatalf("participant path %s want %s", paths[pid], want)
			}
			if b, _ := os.ReadFile(paths[pid]); string(b) != "tee-"+pid {
				t.Fatalf("content %q", b)
			}
		}
		if paths["A"] == paths["B"] || paths["A"] == paths[""] {
			t.Fatal("participants collide")
		}
	}
}

func TestParticipantSessionRootsIncludeLegacyAfterProjectBinding(t *testing.T) {
	root := t.TempDir()
	current := ParticipantSessionRoot(root, "project-1", "conv-1", "part-A")
	legacy := ParticipantSessionRoot(root, "", "conv-1", "part-A")
	roots := ParticipantSessionRoots(root, "project-1", "conv-1", "part-A")
	if len(roots) != 2 || roots[0] != current || roots[1] != legacy {
		t.Fatalf("ParticipantSessionRoots = %v, want [%s %s]", roots, current, legacy)
	}
	if got := ParticipantSessionRoots(root, "", "conv-1", "part-A"); len(got) != 1 {
		t.Fatalf("projectless roots = %v, want one", got)
	}
}

func TestConversationArtifactsRootIsConversationScoped(t *testing.T) {
	root := t.TempDir()
	got := ConversationArtifactsRoot(root, "conv/../1")
	want := filepath.Join(root, "conv-__-1")
	if got != want {
		t.Fatalf("ConversationArtifactsRoot = %q, want %q", got, want)
	}
	if got := ConversationArtifactsRoot("", "conv-1"); got != "" {
		t.Fatalf("empty base returned %q", got)
	}
}

func TestPersistedNoticeRequiresExactAbsolutePath(t *testing.T) {
	root := t.TempDir()
	path, err := WriteTruncFile(SpillOpts{RootDir: root, ConversationID: "conv-1", ExecutionID: "exec-1"}, strings.Repeat("x", 4000))
	if err != nil {
		t.Fatal(err)
	}
	notice := FormatPersistedFromFile(path, 4000, 12000)
	if !strings.Contains(notice, "exact absolute path") || !strings.Contains(notice, "do not prepend the workspace directory") {
		t.Fatalf("notice lacks exact-path guidance: %q", notice)
	}
}
