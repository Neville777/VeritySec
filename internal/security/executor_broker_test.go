package security

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"veritysec/internal/config"
	"veritysec/internal/sandbox/brokerclient"
)

func TestBrokerDisabledKeepsDirectDockerPath(t *testing.T) {
	e := newSandboxTestExecutor(t, "nmap", nil, dockerCfg())
	cmd, _, cleanup, err := e.newToolCommand(context.Background(), "nmap", "nmap", []string{"-sV"})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if len(cmd.Args) < 2 || cmd.Args[0] != "docker" || cmd.Args[1] != "run" {
		t.Fatalf("direct path changed: %v", cmd.Args)
	}
	if (config.BrokerConfig{}).Enabled {
		t.Fatal("broker must default to disabled")
	}
}

func TestBrokerEnabledUnreachableFailsClosed(t *testing.T) {
	out := fakeDocker(t) // a docker on PATH that records any invocation
	e := newSandboxTestExecutor(t, "nmap", nil, dockerCfg())
	e.SetSandboxBroker(config.BrokerConfig{Enabled: true, Socket: filepath.Join(t.TempDir(), "none.sock"),
		TokenFile: filepath.Join(t.TempDir(), "token"), Helper: "sh"})
	_, _, _, err := e.newToolCommand(context.Background(), "nmap", "nmap", []string{"-sV"})
	if err == nil || !strings.Contains(err.Error(), "failing closed") {
		t.Fatalf("expected fail-closed error, got %v", err)
	}
	res, rerr := e.ExecuteTool(context.Background(), "t1", map[string]interface{}{})
	if rerr != nil || res == nil || !res.IsError {
		t.Fatalf("tool run must error when the broker is unreachable: %v %+v", rerr, res)
	}
	if _, serr := os.Stat(out); serr == nil {
		t.Fatal("docker was invoked although the broker is enabled and unreachable")
	}
}

func TestBrokerFallbackToDirectOnlyWhenExplicit(t *testing.T) {
	e := newSandboxTestExecutor(t, "nmap", nil, dockerCfg())
	e.SetSandboxBroker(config.BrokerConfig{Enabled: true, FallbackToDirect: true, Socket: filepath.Join(t.TempDir(), "none.sock"),
		TokenFile: filepath.Join(t.TempDir(), "token"), Helper: "sh"})
	cmd, _, cleanup, err := e.newToolCommand(context.Background(), "nmap", "nmap", []string{"-sV"})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if cmd.Args[0] != "docker" {
		t.Fatalf("fallback should use docker: %v", cmd.Args)
	}
}

func TestPTYRetryRebuildsBrokerHelperWithTTY(t *testing.T) {
	cmd := exec.Command("docker-broker", brokerclient.HelperSubcommand, "--socket", "/s", "--token-file", "/t", "--request-b64", "abc")
	got := dockerPTYRetryCmd(context.Background(), cmd)
	if got == nil || strings.Join(got.Args, " ") != "docker-broker client-run --tty --socket /s --token-file /t --request-b64 abc" {
		t.Fatalf("%v", got)
	}
	d := dockerPTYRetryCmd(context.Background(), exec.Command("docker", "run", "x"))
	if d == nil || strings.Join(d.Args, " ") != "docker run -t x" {
		t.Fatalf("direct retry changed: %v", d)
	}
}
