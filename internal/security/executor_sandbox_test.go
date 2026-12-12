package security

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"veritysec/internal/config"
	"veritysec/internal/mcp"

	"go.uber.org/zap"
)

func newSandboxTestExecutor(t *testing.T, command string, args []string, te config.ToolExecutionConfig) *Executor {
	t.Helper()
	cfg := &config.SecurityConfig{Tools: []config.ToolConfig{{
		Name: "t1", Command: command, Args: args, Enabled: true,
	}}}
	e := NewExecutor(cfg, mcp.NewServer(zap.NewNop()), zap.NewNop())
	e.SetToolExecution(te, t.TempDir())
	t.Cleanup(func() { hostExecRefusedInDocker.Store(false) })
	return e
}

func fakeDocker(t *testing.T) (out string) {
	t.Helper()
	dir := t.TempDir()
	out = filepath.Join(dir, "docker-args.txt")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + out + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return out
}

func dockerCfg() config.ToolExecutionConfig {
	return config.ToolExecutionConfig{
		ContainerRuntime: "docker", DockerImage: "veritysec-tools:latest", Network: "host",
		CapAdd: []string{"NET_RAW"}, Memory: "1g", PidsLimit: 256, TimeoutSeconds: 60,
	}
}

func TestSandboxRuntimeNoneLaunchArgvUnchanged(t *testing.T) {
	orig := commandBuilder
	var gotName string
	var gotArgs []string
	commandBuilder = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		gotName, gotArgs = name, append([]string(nil), args...)
		return exec.CommandContext(ctx, name, args...)
	}
	defer func() { commandBuilder = orig }()

	e := newSandboxTestExecutor(t, "echo", []string{"hello"}, config.ToolExecutionConfig{})
	res, err := e.ExecuteTool(context.Background(), "t1", map[string]interface{}{})
	if err != nil || res.IsError {
		t.Fatalf("unexpected: %v %+v", err, res)
	}
	if gotName != "echo" || strings.Join(gotArgs, " ") != "hello" {
		t.Fatalf("argv changed under runtime none: %q %q", gotName, gotArgs)
	}
	cmd, _, _, err := e.newToolCommand(context.Background(), "echo", "echo", []string{"a", "b"})
	if err != nil || strings.Join(cmd.Args, " ") != "echo a b" {
		t.Fatalf("cmd.Args=%v err=%v", cmd.Args, err)
	}
}

func TestSandboxCommandBuilderSeamNotReplaced(t *testing.T) {
	cmd := commandBuilder(context.Background(), "echo", "x")
	if len(cmd.Args) != 2 || cmd.Args[0] != "echo" {
		t.Fatalf("seam default altered: %v", cmd.Args)
	}
}

func TestSandboxDockerRunsViaDocker(t *testing.T) {
	out := fakeDocker(t)
	e := newSandboxTestExecutor(t, "nmap", []string{"-sV"}, dockerCfg())
	res, err := e.ExecuteTool(context.Background(), "t1", map[string]interface{}{})
	if err != nil || res.IsError {
		t.Fatalf("unexpected: %v %+v", err, res)
	}
	b, rerr := os.ReadFile(out)
	if rerr != nil {
		t.Fatalf("fake docker did not run: %v", rerr)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if lines[0] != "run" {
		t.Fatalf("first arg %q", lines[0])
	}
	joined := "\n" + strings.Join(lines, "\n") + "\n"
	for _, want := range []string{"--read-only", "--cap-drop", "veritysec-tools:latest", "nmap", "-sV"} {
		if !strings.Contains(joined, "\n"+want+"\n") {
			t.Errorf("missing %q in %v", want, lines)
		}
	}
	if ents, _ := os.ReadDir(filepath.Join(e.sandboxBaseDir, "sandbox-runs")); len(ents) != 0 {
		t.Errorf("per-run dir not cleaned up")
	}
}

func TestSandboxDockerRefusalDoesNotRun(t *testing.T) {
	out := fakeDocker(t)
	e := newSandboxTestExecutor(t, "bad name", []string{"hi"}, dockerCfg())
	res, err := e.ExecuteTool(context.Background(), "t1", map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, "forbidden") {
		t.Fatalf("expected refusal result, got %+v", res)
	}
	if _, serr := os.Stat(out); !os.IsNotExist(serr) {
		t.Fatalf("fake docker was executed on refusal")
	}
	if _, _, _, cerr := e.newToolCommand(context.Background(), "docker", "bad name", nil); cerr == nil {
		t.Fatal("expected error from newToolCommand")
	}
}

func sharedVolumes(args []string) []string {
	var vols []string
	for i, a := range args {
		if a == "--volume" && i+1 < len(args) && !strings.HasSuffix(args[i+1], ":/work:rw") && !strings.HasSuffix(args[i+1], ":ro") && !strings.Contains(args[i+1], "sandbox-tools") {
			vols = append(vols, args[i+1])
		}
	}
	return vols
}

func TestSandboxSharedDirIsParticipantPrivateDirectory(t *testing.T) {
	ws := t.TempDir()
	ctxFor := func(conv, proj, participant string) context.Context {
		ctx := mcp.WithMCPConversationID(context.Background(), conv)
		ctx = mcp.WithMCPProjectID(ctx, proj)
		return mcp.WithMCPParticipantID(ctx, participant)
	}
	cases := []struct {
		name, conv, proj, participant, wantDir string
	}{
		{"participant", "c1", "", "pA", filepath.Join(ws, "conversations", "c1", "participants", "pA")},
		{"peer", "c1", "", "pB", filepath.Join(ws, "conversations", "c1", "participants", "pB")},
		{"participant in project", "c1", "p9", "pA", filepath.Join(ws, "projects", "p9", "participants", "pA")},
		{"legacy conversation", "c1", "", "", filepath.Join(ws, "conversations", "c1")},
		{"legacy project-bound now matches the agent workspace", "c1", "p9", "", filepath.Join(ws, "projects", "p9")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := fakeDocker(t)
			e := newSandboxTestExecutor(t, "nmap", nil, dockerCfg())
			e.SetWorkspaceBase(ws)
			cmd, _, cleanup, err := e.newToolCommand(ctxFor(tc.conv, tc.proj, tc.participant), "nmap", "nmap", []string{"-sV"})
			if err != nil {
				t.Fatalf("newToolCommand (SharedDir validation): %v", err)
			}
			defer cleanup()
			if err := cmd.Run(); err != nil {
				t.Fatal(err)
			}
			raw, _ := os.ReadFile(out)
			vols := sharedVolumes(strings.Split(strings.TrimSpace(string(raw)), "\n"))
			want := tc.wantDir + ":" + tc.wantDir + ":rw"
			if len(vols) != 1 || vols[0] != want {
				t.Fatalf("shared mount = %v, want only %s", vols, want)
			}
			if st, err := os.Stat(tc.wantDir); err != nil || !st.IsDir() {
				t.Fatalf("shared dir not created: %v", err)
			}
		})
	}
}

func TestSandboxSharedDirRejectsSymlinkEscape(t *testing.T) {
	ws := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "conversations", "c1", "participants"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The participant directory itself is a symlink leaving the participants root: validation must refuse the mount.
	if err := os.Symlink(outside, filepath.Join(ws, "conversations", "c1", "participants", "pA")); err != nil {
		t.Fatal(err)
	}
	fakeDocker(t)
	e := newSandboxTestExecutor(t, "nmap", nil, dockerCfg())
	e.SetWorkspaceBase(ws)
	ctx := mcp.WithMCPParticipantID(mcp.WithMCPConversationID(context.Background(), "c1"), "pA")
	_, _, cleanup, err := e.newToolCommand(ctx, "nmap", "nmap", nil)
	if err == nil {
		cleanup()
		t.Fatal("symlinked participant directory was mounted")
	}
}

func TestSandboxPublishedDirIsReadOnlyForParticipantRunsOnly(t *testing.T) {
	ws := t.TempDir()
	run := func(t *testing.T, ctx context.Context) []string {
		out := fakeDocker(t)
		e := newSandboxTestExecutor(t, "nmap", nil, dockerCfg())
		e.SetWorkspaceBase(ws)
		cmd, _, cleanup, err := e.newToolCommand(ctx, "nmap", "nmap", []string{"-sV"})
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(out)
		return strings.Split(strings.TrimSpace(string(raw)), "\n")
	}
	roVols := func(args []string) (ro, rw []string) {
		for i, a := range args {
			if a == "--volume" && i+1 < len(args) {
				v := args[i+1]
				if strings.HasSuffix(v, ":ro") {
					ro = append(ro, v)
				} else if strings.HasSuffix(v, ":rw") && !strings.Contains(v, "sandbox-tools") && !strings.HasSuffix(v, ":/work:rw") {
					rw = append(rw, v)
				}
			}
		}
		return
	}
	t.Run("participant", func(t *testing.T) {
		ctx := mcp.WithMCPParticipantID(mcp.WithMCPConversationID(context.Background(), "c1"), "pA")
		args := run(t, ctx)
		shared := filepath.Join(ws, "conversations", "c1", "shared")
		priv := filepath.Join(ws, "conversations", "c1", "participants", "pA")
		ro, rw := roVols(args)
		if len(ro) != 1 || ro[0] != shared+":"+shared+":ro" {
			t.Fatalf("ro mounts = %v", ro)
		}
		if len(rw) != 1 || rw[0] != priv+":"+priv+":rw" {
			t.Fatalf("rw mounts = %v", rw)
		}
		joined := strings.Join(args, " ")
		for _, must := range []string{"--read-only", "--cap-drop ALL", "no-new-privileges"} {
			if !strings.Contains(joined, must) {
				t.Fatalf("missing %q", must)
			}
		}
	})
	t.Run("legacy run unchanged", func(t *testing.T) {
		ctx := mcp.WithMCPConversationID(context.Background(), "c2")
		ro, _ := roVols(run(t, ctx))
		if len(ro) != 0 {
			t.Fatalf("legacy run got a read-only mount: %v", ro)
		}
	})
	t.Run("shared symlinked outside is refused", func(t *testing.T) {
		outside := t.TempDir()
		base := filepath.Join(ws, "conversations", "c3")
		if err := os.MkdirAll(base, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(base, "shared")); err != nil {
			t.Fatal(err)
		}
		fakeDocker(t)
		e := newSandboxTestExecutor(t, "nmap", nil, dockerCfg())
		e.SetWorkspaceBase(ws)
		ctx := mcp.WithMCPParticipantID(mcp.WithMCPConversationID(context.Background(), "c3"), "pA")
		if _, _, cleanup, err := e.newToolCommand(ctx, "nmap", "nmap", nil); err == nil {
			cleanup()
			t.Fatal("shared dir symlinked outside the workspace was mounted")
		}
	})
}
