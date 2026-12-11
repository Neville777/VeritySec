package security

import (
	"os/exec"
	"strings"
	"testing"

	"veritysec/internal/mcp"
)

func TestApplyEgressEnvInjectsProxyAndKeepsNoProxy(t *testing.T) {
	cmd := &exec.Cmd{Env: []string{"PATH=/bin", "HTTP_PROXY=http://stale:1", "NO_PROXY=internal.example"}}
	applyEgressEnv(cmd, &mcp.ResolvedEnvironment{
		ID: "env-1", EgressProfile: "lab", EgressVersion: 3, EgressProxy: "socks5://127.0.0.1:1080",
		EgressDNS: "1.1.1.1", EgressBind: "10.0.0.5", EgressProxychains: "/tmp/px.conf",
	})
	env := strings.Join(cmd.Env, "\n")
	for _, want := range []string{
		"HTTP_PROXY=socks5://127.0.0.1:1080", "HTTPS_PROXY=socks5://127.0.0.1:1080",
		"ALL_PROXY=socks5://127.0.0.1:1080", "NO_PROXY=internal.example",
		"VERITYSEC_EGRESS_DNS=1.1.1.1", "VERITYSEC_EGRESS_BIND=10.0.0.5",
		"PROXYCHAINS_CONF_FILE=/tmp/px.conf", "VERITYSEC_EGRESS_PROFILE=lab",
		"VERITYSEC_EGRESS_ENVIRONMENT=env-1",
	} {
		if !strings.Contains(env, want) {
			t.Fatalf("missing %q in %s", want, env)
		}
	}
	if strings.Contains(env, "http://stale:1") {
		t.Fatalf("stale proxy not replaced: %s", env)
	}
}

func TestApplyEgressEnvWithoutProfileIsNoop(t *testing.T) {
	cmd := &exec.Cmd{Env: []string{"PATH=/bin"}}
	applyEgressEnv(cmd, &mcp.ResolvedEnvironment{})
	if strings.Join(cmd.Env, "\n") != "PATH=/bin" {
		t.Fatalf("empty egress changed env: %v", cmd.Env)
	}
}
