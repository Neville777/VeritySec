package security

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	"veritysec/internal/config"
	"veritysec/internal/mcp"
)

func egressForTest(proxy, dns, bind, proxychains string) *mcp.ResolvedEnvironment {
	return &mcp.ResolvedEnvironment{
		ID: "env-1", EgressProfile: "lab", EgressVersion: 2,
		EgressProxy: proxy, EgressDNS: dns, EgressBind: bind, EgressProxychains: proxychains,
	}
}

func TestEgressCompatibilityErrors(t *testing.T) {
	docker := EgressBoundary{Runtime: "docker", Image: "img", Network: "host"}
	host := EgressBoundary{Runtime: "host"}
	cases := []struct {
		name       string
		toolNet    string
		egress     *mcp.ResolvedEnvironment
		boundary   EgressBoundary
		sandboxNet string
		wantErr    bool
	}{
		{"tcp proxy on host", "tcp_proxy", egressForTest("socks5://127.0.0.1:1080", "", "", ""), host, "", false},
		{"raw socket without proxychains", "raw_socket", egressForTest("socks5://127.0.0.1:1080", "", "", ""), host, "", true},
		{"raw socket with proxychains", "raw_socket", egressForTest("socks5://127.0.0.1:1080", "", "", "/etc/proxychains4.conf"), host, "", false},
		{"raw socket direct is allowed", "raw_socket", egressForTest("", "", "", ""), host, "", false},
		{"any mode allowed", "any", egressForTest("socks5://127.0.0.1:1080", "", "", ""), host, "", false},
		{"empty mode allowed", "", egressForTest("socks5://127.0.0.1:1080", "", "", ""), host, "", false},
		{"unknown mode", "udp_magic", egressForTest("socks5://127.0.0.1:1080", "", "", ""), host, "", true},
		{"docker network none with proxy", "tcp_proxy", egressForTest("socks5://127.0.0.1:1080", "", "", ""), docker, "none", true},
		{"docker network none with dns only", "any", egressForTest("", "1.1.1.1", "", ""), docker, "none", true},
		{"docker network none without profile values", "any", egressForTest("", "", "", ""), docker, "none", false},
		{"docker network none with bind only", "any", egressForTest("", "", "10.0.0.5", ""), docker, "none", true},
		{"docker network none with proxychains only", "any", egressForTest("", "", "", "/etc/proxychains4.conf"), docker, "none", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := egressCompatibilityError("tool", tc.toolNet, tc.egress, tc.boundary, tc.sandboxNet)
			if tc.wantErr != (err != nil) {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestEgressContainerEnvCarriesProfileAndNothingElse(t *testing.T) {
	if got := egressContainerEnv(nil); got != nil {
		t.Fatalf("nil egress: %v", got)
	}
	env := egressContainerEnv(egressForTest("socks5://user:secret@127.0.0.1:1080", "1.1.1.1", "", ""))
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if env[key] != "socks5://user:secret@127.0.0.1:1080" {
			t.Errorf("%s = %q", key, env[key])
		}
	}
	if env["NO_PROXY"] == "" {
		t.Error("NO_PROXY not set")
	}
	if env["VERITYSEC_EGRESS_DNS"] != "1.1.1.1" || env["VERITYSEC_EGRESS_ENVIRONMENT"] != "env-1" || env["VERITYSEC_EGRESS_PROFILE"] != "lab" {
		t.Fatalf("profile markers missing: %v", env)
	}
	if _, ok := env["VERITYSEC_EGRESS_BIND"]; ok {
		t.Fatalf("unset bind forwarded: %v", env)
	}
	if plain := egressContainerEnv(egressForTest("", "", "", "")); len(plain) != 2 {
		t.Fatalf("empty profile should only carry markers: %v", plain)
	}
}

func TestContainerExecutionReceivesEgressThroughEnvFile(t *testing.T) {
	orig := commandBuilder
	defer func() { commandBuilder = orig }()
	var argv []string
	var envFileBody string
	var envFilePath string
	commandBuilder = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		if name != "docker" {
			t.Fatalf("unexpected command %q", name)
		}
		argv = append([]string{name}, args...)
		for i, arg := range args {
			if arg == "--env-file" && i+1 < len(args) {
				envFilePath = args[i+1]
				body, err := os.ReadFile(envFilePath)
				if err != nil {
					t.Fatalf("read env file: %v", err)
				}
				envFileBody = string(body)
			}
		}
		return exec.CommandContext(ctx, "true")
	}
	e := newSandboxTestExecutor(t, "curl", []string{"-sS", "https://example.com"}, dockerCfg())
	e.toolExec.Network = "host"
	e.toolIndex["t1"].Network = "tcp_proxy"
	ctx, ref := mcp.WithResolvedEnvironment(context.Background())
	*ref = *egressForTest("socks5://user:secret@127.0.0.1:1080", "", "", "")
	ctx = authContextWithTrustedEgress(ctx, ref.ID)
	res, err := e.ExecuteTool(ctx, "t1", map[string]interface{}{})
	if err != nil || res.IsError {
		t.Fatalf("unexpected: %v %+v", err, res)
	}
	if envFileBody == "" {
		t.Fatalf("container did not receive an env file: %v", argv)
	}
	for _, want := range []string{
		"HTTP_PROXY=socks5://user:secret@127.0.0.1:1080",
		"HTTPS_PROXY=socks5://user:secret@127.0.0.1:1080",
		"NO_PROXY=localhost,127.0.0.1,::1",
		"VERITYSEC_EGRESS_ENVIRONMENT=env-1",
	} {
		if !strings.Contains(envFileBody, want) {
			t.Errorf("missing %q in env file:\n%s", want, envFileBody)
		}
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "--env-file") {
		t.Fatalf("docker argv lacks --env-file: %v", argv)
	}
	if strings.Contains(joined, "secret") {
		t.Errorf("credential leaked into docker argv: %v", argv)
	}
	if info, statErr := os.Stat(envFilePath); statErr == nil && info.Mode().Perm() != 0o600 {
		t.Errorf("env file mode = %o", info.Mode().Perm())
	}
	if _, statErr := os.Stat(envFilePath); !os.IsNotExist(statErr) {
		t.Errorf("env file survived cleanup: %v", statErr)
	}
}

func TestWriteEgressEnvFileIsPrivateAndCleaned(t *testing.T) {
	dir := t.TempDir()
	path, err := writeEgressEnvFile(dir, map[string]string{"HTTP_PROXY": "socks5://u:p@127.0.0.1:1080"})
	if err != nil || path == "" {
		t.Fatalf("write: %q %v", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", info.Mode().Perm())
	}
	if _, err := writeEgressEnvFile(dir, map[string]string{"OK": "line1\nline2"}); err == nil || !strings.Contains(err.Error(), "newline") {
		t.Fatalf("newline value should be rejected: %v", err)
	}
}

func TestContainerExecutionRefusesUnpinnableRawSocketProfile(t *testing.T) {
	out := fakeDocker(t)
	e := newSandboxTestExecutor(t, "masscan", []string{"1.2.3.4"}, dockerCfg())
	e.toolIndex["t1"].Network = "raw_socket"
	ctx, ref := mcp.WithResolvedEnvironment(context.Background())
	*ref = *egressForTest("socks5://127.0.0.1:1080", "", "", "")
	res, err := e.ExecuteTool(ctx, "t1", map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, "proxychains_conf") {
		t.Fatalf("expected compatibility refusal, got %+v", res)
	}
	if _, serr := os.Stat(out); !os.IsNotExist(serr) {
		t.Fatalf("docker ran despite incompatible profile")
	}
}

// authContextWithTrustedEgress only attaches the environment ID markers; the
// authorizer is not part of this package, so the holder is filled directly.
func authContextWithTrustedEgress(ctx context.Context, envID string) context.Context {
	return mcp.WithMCPEnvironmentID(ctx, envID)
}

func TestExecutorPinsThroughObserverBeforeDispatch(t *testing.T) {
	origBuilder := commandBuilder
	defer func() { commandBuilder = origBuilder }()
	commandBuilder = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "true")
	}
	e := newSandboxTestExecutor(t, "curl", nil, config.ToolExecutionConfig{})
	e.toolIndex["t1"].Network = "tcp_proxy"
	var observedExecution, observedProfile string
	e.SetEgressObserver(func(ctx context.Context, toolName string, boundary EgressBoundary, egress *mcp.ResolvedEnvironment) error {
		observedExecution = mcp.MCPExecutionIDFromContext(ctx)
		observedProfile = egress.EgressProfile
		if boundary.Runtime != "host" {
			t.Errorf("boundary = %+v", boundary)
		}
		return nil
	})
	ctx, ref := mcp.WithResolvedEnvironment(context.Background())
	*ref = *egressForTest("socks5://127.0.0.1:1080", "", "", "")
	ctx = mcp.WithMCPExecutionID(ctx, "exec-42")
	if _, err := e.ExecuteTool(ctx, "t1", map[string]interface{}{}); err != nil {
		t.Fatal(err)
	}
	if observedExecution != "exec-42" || observedProfile != "lab" {
		t.Fatalf("observer saw execution=%q profile=%q", observedExecution, observedProfile)
	}
}

func TestEgressObserverFailureRefusesExecution(t *testing.T) {
	origBuilder := commandBuilder
	defer func() { commandBuilder = origBuilder }()
	ran := false
	commandBuilder = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		ran = true
		return exec.CommandContext(ctx, "true")
	}
	e := newSandboxTestExecutor(t, "curl", nil, config.ToolExecutionConfig{})
	e.toolIndex["t1"].Network = "tcp_proxy"
	e.SetEgressObserver(func(context.Context, string, EgressBoundary, *mcp.ResolvedEnvironment) error {
		return errTestObserver
	})
	ctx, ref := mcp.WithResolvedEnvironment(context.Background())
	*ref = *egressForTest("socks5://127.0.0.1:1080", "", "", "")
	ctx = mcp.WithMCPExecutionID(ctx, "exec-1")
	res, err := e.ExecuteTool(ctx, "t1", map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, "could not be pinned") || ran {
		t.Fatalf("unpinned execution ran: res=%+v ran=%v", res, ran)
	}
}

var errTestObserver = &egressTestError{}

type egressTestError struct{}

func (*egressTestError) Error() string { return "ledger unavailable" }

func TestProbeEgressUsesBoundaryAndRecordsObservation(t *testing.T) {
	origBuilder := commandBuilder
	defer func() { commandBuilder = origBuilder }()
	var gotName string
	var gotArgs []string
	commandBuilder = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		gotName, gotArgs = name, append([]string(nil), args...)
		return exec.CommandContext(ctx, "echo", "203.0.113.9")
	}
	result := ProbeEgress(context.Background(), EgressProbeSnapshot{Runtime: "host", ProxyURL: "socks5://127.0.0.1:1080", ProfileName: "lab"})
	if !result.Verified || result.ObservedIP != "203.0.113.9" || result.Method != "host-curl-proxy" {
		t.Fatalf("probe result: %+v", result)
	}
	if gotName != "curl" || !strings.Contains(strings.Join(gotArgs, " "), "--proxy socks5://127.0.0.1:1080") {
		t.Fatalf("probe command: %s %v", gotName, gotArgs)
	}
}

func TestProbeEgressRejectsNonIPOutput(t *testing.T) {
	origBuilder := commandBuilder
	defer func() { commandBuilder = origBuilder }()
	commandBuilder = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "echo", "proxy authentication required")
	}
	result := ProbeEgress(context.Background(), EgressProbeSnapshot{Runtime: "host"})
	if result.Verified || !strings.Contains(result.Detail, "not an IP") {
		t.Fatalf("probe result: %+v", result)
	}
}

func TestProbeEgressRunsInsideContainer(t *testing.T) {
	origBuilder := commandBuilder
	defer func() { commandBuilder = origBuilder }()
	var gotName string
	var gotArgs []string
	commandBuilder = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		gotName, gotArgs = name, append([]string(nil), args...)
		return exec.CommandContext(ctx, "echo", "198.51.100.7")
	}
	result := ProbeEgress(context.Background(), EgressProbeSnapshot{
		Runtime: "docker", Image: "veritysec-tools:latest", Network: "host",
		ProxyURL: "socks5://127.0.0.1:1080",
	})
	if !result.Verified || result.ObservedIP != "198.51.100.7" || result.Method != "docker-curl" {
		t.Fatalf("probe result: %+v", result)
	}
	if gotName != "docker" {
		t.Fatalf("probe ran on host binary %q", gotName)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"run --rm --network host", "-e HTTP_PROXY=socks5://127.0.0.1:1080", "veritysec-tools:latest curl"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %q", want, joined)
		}
	}
}

func TestEgressProbeCommandDryRun(t *testing.T) {
	if _, _, err := EgressProbeCommand(EgressProbeSnapshot{Runtime: "docker"}); err == nil {
		t.Fatal("docker probe without image should fail")
	}
	name, args, err := EgressProbeCommand(EgressProbeSnapshot{Runtime: "host", ProxychainsConf: "/etc/proxychains4.conf"})
	if err != nil || name != "proxychains4" || !strings.Contains(strings.Join(args, " "), "-f /etc/proxychains4.conf curl") {
		t.Fatalf("proxychains probe: %q %v %v", name, args, err)
	}
	name, args, err = EgressProbeCommand(EgressProbeSnapshot{Runtime: "host", BindAddress: "10.0.0.5"})
	if err != nil || name != "curl" || !strings.Contains(strings.Join(args, " "), "--interface 10.0.0.5") {
		t.Fatalf("bind probe: %q %v %v", name, args, err)
	}
}
