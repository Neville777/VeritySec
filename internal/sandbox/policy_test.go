package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fixture struct {
	root, outside string
	pol           *Policy
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "data")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{root, outside, filepath.Join(root, "sandbox-runs", "r1"), filepath.Join(root, "sandbox-tools"), filepath.Join(root, "ws", "conv", "p"), filepath.Join(root, "ws", "conv", "shared")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pol := &Policy{
		Images: []string{"veritysec-tools:latest"}, Roots: []string{root}, CapAdd: []string{"NET_RAW"},
		BridgeNetworks: []string{"veritysec-tools"}, MaxMemoryBytes: 2 << 30, MaxPids: 512, MaxTimeoutSecs: 1000,
	}
	if err := pol.Init(); err != nil {
		t.Fatal(err)
	}
	return fixture{root: root, outside: outside, pol: pol}
}

func (f fixture) req() Request {
	return Request{
		Image: "veritysec-tools:latest", Argv: []string{"nmap", "-sV", "10.0.0.1"}, Memory: "1g", PidsLimit: 256,
		Network: "none", CapAdd: []string{"NET_RAW"}, TimeoutSecs: 60,
		Mounts: []Mount{{Host: filepath.Join(f.root, "sandbox-runs", "r1"), Container: "/work"}},
	}
}

func TestPolicyAllowsValidRequest(t *testing.T) {
	f := newFixture(t)
	b, err := f.pol.Check(f.req(), "abc123")
	if err != nil {
		t.Fatal(err)
	}
	j := "\n" + strings.Join(b.Args, "\n") + "\n"
	for _, want := range []string{"--rm", "--read-only", "--cap-drop\nALL", "--security-opt\nno-new-privileges", "--pids-limit\n256", "--memory\n1g", "veritysec.broker=1", "--name\nveritysec-broker-abc123"} {
		if !strings.Contains(j, "\n"+want+"\n") {
			t.Errorf("missing fixed flag %q in %v", want, b.Args)
		}
	}
}

func TestPolicyRejections(t *testing.T) {
	f := newFixture(t)
	link := filepath.Join(f.root, "sandbox-runs", "escape")
	if err := os.Symlink(f.outside, link); err != nil {
		t.Fatal(err)
	}
	envf := filepath.Join(f.outside, "env")
	_ = os.WriteFile(envf, []byte("A=b\n"), 0o600)
	inEnv := filepath.Join(f.root, "sandbox-runs", "env")
	_ = os.WriteFile(inEnv, []byte("A=b\n"), 0o600)
	envLink := filepath.Join(f.root, "sandbox-runs", "envlink")
	_ = os.Symlink(envf, envLink)

	work := func(h string) []Mount { return []Mount{{Host: h, Container: "/work"}} }
	cases := []struct {
		name string
		mut  func(*Request)
		want string
	}{
		{"image not allowlisted", func(r *Request) { r.Image = "alpine" }, "not allowlisted"},
		{"image digest not listed", func(r *Request) { r.Image = "veritysec-tools@sha256:abc" }, "not allowlisted"},
		{"privileged", func(r *Request) { r.Privileged = true }, "privileged"},
		{"devices", func(r *Request) { r.Devices = []string{"/dev/sda"} }, "devices"},
		{"security opt", func(r *Request) { r.SecurityOpt = []string{"seccomp=unconfined"} }, "security_opt"},
		{"pid host", func(r *Request) { r.PidMode = "host" }, "pid/ipc/uts"},
		{"ipc host", func(r *Request) { r.IpcMode = "host" }, "pid/ipc/uts"},
		{"uts host", func(r *Request) { r.UtsMode = "host" }, "pid/ipc/uts"},
		{"host network", func(r *Request) { r.Network = "host" }, "host network"},
		{"unknown network", func(r *Request) { r.Network = "container:other" }, "not allowed"},
		{"bridge not allowlisted", func(r *Request) { r.Network = "bridge"; r.BridgeNetwork = "prod-internal" }, "not allowlisted"},
		{"cap outside allowlist", func(r *Request) { r.CapAdd = []string{"SYS_ADMIN"} }, "capability"},
		{"cap NET_ADMIN", func(r *Request) { r.CapAdd = []string{"NET_ADMIN"} }, "capability"},
		{"memory over cap", func(r *Request) { r.Memory = "64g" }, "exceeds"},
		{"memory bad", func(r *Request) { r.Memory = "lots" }, "memory"},
		{"pids over cap", func(r *Request) { r.PidsLimit = 100000 }, "pids_limit"},
		{"pids zero", func(r *Request) { r.PidsLimit = 0 }, "pids_limit"},
		{"timeout over cap", func(r *Request) { r.TimeoutSecs = 99999 }, "timeout_seconds"},
		{"user root", func(r *Request) { r.User = "0:0" }, "user"},
		{"env newline", func(r *Request) { r.Env = map[string]string{"A": "x\nB=y"} }, "newline"},
		{"env NUL", func(r *Request) { r.Env = map[string]string{"A": "x\x00"} }, "newline or NUL"},
		{"env bad key", func(r *Request) { r.Env = map[string]string{"A B": "x"} }, "env key"},
		{"mount outside root", func(r *Request) { r.Mounts = work(f.outside) }, "outside the allowed roots"},
		{"mount traversal", func(r *Request) { r.Mounts = work(f.root + "/sandbox-runs/../../outside") }, "clean absolute"},
		{"mount symlink escape", func(r *Request) { r.Mounts = work(link) }, "outside the allowed roots"},
		{"mount parent of root", func(r *Request) { r.Mounts = work(filepath.Dir(f.root)) }, "outside the allowed roots"},
		{"mount /", func(r *Request) { r.Mounts = work("/") }, "not allowed"},
		{"mount docker.sock dir", func(r *Request) { r.Mounts = work("/var/run") }, "denied"},
		{"mount /proc", func(r *Request) { r.Mounts = work("/proc") }, "denied"},
		{"mount /sys", func(r *Request) { r.Mounts = work("/sys") }, "denied"},
		{"mount colon injection", func(r *Request) {
			r.Mounts = work(f.root + "/sandbox-runs/r1:/etc:rw")
		}, "forbidden"},
		{"work mount read-only", func(r *Request) { r.Mounts[0].RO = true }, "read-write"},
		{"no work mount", func(r *Request) { r.Mounts = nil }, "/work"},
		{"unknown mount target", func(r *Request) {
			r.Mounts = append(r.Mounts, Mount{Host: filepath.Join(f.root, "sandbox-tools"), Container: "/etc"})
		}, "not allowed"},
		{"shared dir equals root", func(r *Request) {
			r.Mounts = append(r.Mounts, Mount{Host: f.root, Container: f.root})
		}, "SharedDir"},
		{"env_file outside", func(r *Request) { r.EnvFile = envf }, "env_file"},
		{"env_file symlink out", func(r *Request) { r.EnvFile = envLink }, "env_file"},
		{"env_file missing", func(r *Request) { r.EnvFile = filepath.Join(f.root, "sandbox-runs", "nope") }, "env_file"},
		{"reserved label", func(r *Request) { r.Labels = map[string]string{"veritysec.broker.id": "x"} }, "label"},
		{"argv0 path", func(r *Request) { r.Argv = []string{"/bin/sh", "-c", "id"} }, "Argv[0]"},
		{"argv0 shell meta", func(r *Request) { r.Argv = []string{"sh;id"} }, "Argv[0]"},
		{"argv empty", func(r *Request) { r.Argv = nil }, "Argv"},
		{"workdir override", func(r *Request) { r.Workdir = "/" }, "workdir"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := f.req()
			c.mut(&r)
			_, err := f.pol.Check(r, "id1")
			if err == nil {
				t.Fatalf("expected rejection containing %q", c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q does not contain %q", err, c.want)
			}
		})
	}
	// Sanity: the env_file inside the root is accepted.
	r := f.req()
	r.EnvFile = inEnv
	if _, err := f.pol.Check(r, "id2"); err != nil {
		t.Fatalf("valid env_file rejected: %v", err)
	}
}

func TestPolicyInitRejectsDangerousRoots(t *testing.T) {
	for _, root := range []string{"/", "/var", "/var/run", "/proc", "/etc", "/sys"} {
		p := &Policy{Images: []string{"i"}, Roots: []string{root}, MaxMemoryBytes: 1, MaxPids: 1, MaxTimeoutSecs: 1}
		if err := p.Init(); err == nil {
			t.Errorf("root %q accepted", root)
		}
	}
}

func TestPolicyHostNetworkOptIn(t *testing.T) {
	f := newFixture(t)
	f.pol.AllowHostNetwork = true
	r := f.req()
	r.Network = "host"
	if _, err := f.pol.Check(r, "x1"); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyTimeoutDefaultsToCap(t *testing.T) {
	f := newFixture(t)
	r := f.req()
	r.TimeoutSecs = 0
	b, err := f.pol.Check(r, "x2")
	if err != nil || b.TimeoutSecs != 1000 {
		t.Fatalf("got %v %v", b, err)
	}
}

// stripBrokerOnly removes the flags only the broker adds (--name, --label) so the rest can be compared.
func stripBrokerOnly(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--name" || args[i] == "--label" {
			i++
			continue
		}
		out = append(out, args[i])
	}
	return out
}

// The broker must build exactly the argv the direct path builds for the same valid request.
func TestBrokerArgsMatchDirectArgs(t *testing.T) {
	f := newFixture(t)
	run := filepath.Join(f.root, "sandbox-runs", "r1")
	shared := filepath.Join(f.root, "ws", "conv", "p")
	ro := filepath.Join(f.root, "ws", "conv", "shared")
	tools := filepath.Join(f.root, "sandbox-tools")
	envf := filepath.Join(f.root, "sandbox-runs", "e.env")
	_ = os.WriteFile(envf, []byte("A=b\n"), 0o600)
	direct := Options{
		Image: "veritysec-tools:latest", Network: "bridge", BridgeNetwork: "veritysec-tools", CapAdd: []string{"NET_RAW"},
		Memory: "1g", PidsLimit: 256, WorkDir: run, SharedDir: shared, SharedRoot: filepath.Dir(shared),
		ReadOnlyDir: ro, ReadOnlyRoot: filepath.Dir(ro), ToolsDir: tools, EnvFile: envf,
		Argv: []string{"nmap", "-sV"},
	}
	want, err := BuildRunArgs(direct)
	if err != nil {
		t.Fatal(err)
	}
	for _, tty := range []bool{false, true} {
		direct.TTY = tty
		want, _ = BuildRunArgs(direct)
		req := RequestFromOptions(direct, 60)
		b, err := f.pol.Check(req, "par1")
		if err != nil {
			t.Fatal(err)
		}
		if got := stripBrokerOnly(b.Args); !reflect.DeepEqual(got, want) {
			t.Fatalf("tty=%v args differ\nbroker: %v\ndirect: %v", tty, got, want)
		}
	}
}

func TestDirectArgsUnchangedWithoutBrokerOptions(t *testing.T) {
	f := newFixture(t)
	args, err := BuildRunArgs(Options{Image: "x", Network: "none", Memory: "1g", PidsLimit: 1, WorkDir: filepath.Join(f.root, "sandbox-runs", "r1"), Argv: []string{"id"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range args {
		if a == "--name" || a == "--label" || a == "-t" {
			t.Fatalf("direct args gained broker-only flag %q", a)
		}
	}
	if args[0] != "run" || args[1] != "--rm" {
		t.Fatalf("unexpected head %v", args[:3])
	}
}

func TestPolicyPathMapTranslatesAppPathsToHostPaths(t *testing.T) {
	f := newFixture(t)
	// The app sees /app/data/...; the host (and the broker, at the same path) has f.root.
	app := "/app/data"
	f.pol.PathMaps = []PathMap{{App: app, Host: f.root}}
	if err := f.pol.Init(); err != nil {
		t.Fatal(err)
	}
	r := f.req()
	r.Mounts = []Mount{
		{Host: app + "/sandbox-runs/r1", Container: "/work"},
		{Host: app + "/ws/conv/p", Container: app + "/ws/conv/p"},
		{Host: app + "/ws/conv/shared", Container: app + "/ws/conv/shared", RO: true},
	}
	r.Workdir = app + "/ws/conv/p"
	b, err := f.pol.Check(r, "pm1")
	if err != nil {
		t.Fatal(err)
	}
	j := "\n" + strings.Join(b.Args, "\n") + "\n"
	for _, want := range []string{
		"--volume\n" + f.root + "/sandbox-runs/r1:/work:rw",
		"--volume\n" + f.root + "/ws/conv/p:" + app + "/ws/conv/p:rw",
		"--volume\n" + f.root + "/ws/conv/shared:" + app + "/ws/conv/shared:ro",
		"--workdir\n" + app + "/ws/conv/p",
	} {
		if !strings.Contains(j, "\n"+want+"\n") {
			t.Errorf("missing %q in %v", want, b.Args)
		}
	}
	// An app path that maps outside the allowed root is still refused.
	r.Mounts = []Mount{{Host: app + "/../x", Container: "/work"}}
	if _, err := f.pol.Check(r, "pm2"); err == nil {
		t.Fatal("traversal through a mapped prefix accepted")
	}
	// An unmapped path is validated as-is (and refused here).
	r.Mounts = []Mount{{Host: "/srv/other", Container: "/work"}}
	if _, err := f.pol.Check(r, "pm3"); err == nil {
		t.Fatal("unmapped outside path accepted")
	}
}
