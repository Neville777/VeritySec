package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSharedDir(t *testing.T) {
	tmp := t.TempDir()
	work := filepath.Join(tmp, "work")
	root := filepath.Join(tmp, "conversations")
	conv := filepath.Join(root, "c1")
	outside := filepath.Join(tmp, "outside")
	file := filepath.Join(root, "file.txt")
	for _, d := range []string{work, conv, outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(file, []byte("x"), 0o600)
	link := filepath.Join(root, "link")
	_ = os.Symlink(outside, link)
	comma := filepath.Join(root, "a,b")
	_ = os.MkdirAll(comma, 0o700)

	cases := []struct {
		name      string
		dir, root string
		wantErr   bool
	}{
		{"valid", conv, root, false},
		{"empty root", conv, "", true},
		{"relative", "conversations/c1", root, true},
		{"missing", filepath.Join(root, "nope"), root, true},
		{"not a dir", file, root, true},
		{"dotdot", root + "/c1/../c1", root, true},
		{"outside root", outside, root, true},
		{"root itself", root, root, true},
		{"symlink escape", link, root, true},
		{"comma", comma, root, true},
		{"colon", conv + ":x", root, true},
		{"nul", conv + "\x00", root, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args, err := BuildRunArgs(Options{
				Image: "img", Network: "none", Memory: "512m", PidsLimit: 64,
				WorkDir: work, Argv: []string{"nuclei"},
				SharedDir: c.dir, SharedRoot: c.root,
			})
			if c.wantErr {
				if err == nil {
					t.Fatalf("expected refusal, got %v", args)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			j := strings.Join(args, " ")
			if !strings.Contains(j, "--volume "+conv+":"+conv+":rw") || !strings.Contains(j, "--workdir "+conv) ||
				!strings.Contains(j, work+":/work:rw") {
				t.Fatalf("unexpected args: %s", j)
			}
		})
	}
}

func TestReadOnlyDirMount(t *testing.T) {
	ws := tempDir(t)
	shared := filepath.Join(ws, "shared")
	if err := os.MkdirAll(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	priv := filepath.Join(ws, "participants", "p1")
	if err := os.MkdirAll(priv, 0o755); err != nil {
		t.Fatal(err)
	}
	work := tempDir(t)
	base := Options{Image: "img", Network: "host", Memory: "512m", PidsLimit: 64, WorkDir: work, Argv: []string{"ls"},
		SharedDir: priv, SharedRoot: filepath.Join(ws, "participants")}
	opt := base
	opt.ReadOnlyDir, opt.ReadOnlyRoot = shared, ws
	got, err := BuildRunArgs(opt)
	if err != nil {
		t.Fatal(err)
	}
	has := func(a []string, v string) bool {
		for i := range a {
			if a[i] == "--volume" && i+1 < len(a) && a[i+1] == v {
				return true
			}
		}
		return false
	}
	if !has(got, shared+":"+shared+":ro") || !has(got, priv+":"+priv+":rw") {
		t.Fatalf("mounts wrong: %q", got)
	}
	for _, must := range []string{"--read-only", "--cap-drop", "no-new-privileges"} {
		if !strings.Contains(strings.Join(got, " "), must) {
			t.Fatalf("missing %s", must)
		}
	}
	// A shared dir symlinked outside the workspace is refused.
	outside := tempDir(t)
	link := filepath.Join(ws, "sharedlink")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	bad := base
	bad.ReadOnlyDir, bad.ReadOnlyRoot = link, ws
	if _, err := BuildRunArgs(bad); err == nil {
		t.Fatal("symlink escaping the workspace accepted")
	}
	// Without it, no :ro volume.
	plain, err := BuildRunArgs(base)
	if err != nil || strings.Contains(strings.Join(plain, " "), ":ro") {
		t.Fatalf("plain run: %v %q", err, plain)
	}
}
