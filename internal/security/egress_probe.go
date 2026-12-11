package security

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// EgressProbeSnapshot is the immutable profile revision pinned to an execution.
// Verification runs from the execution boundary described by Runtime/Image/Network.
type EgressProbeSnapshot struct {
	ProfileName     string   `json:"profile_name"`
	ProfileVersion  int      `json:"profile_version"`
	ProxyURL        string   `json:"proxy_url,omitempty"`
	DNSResolver     string   `json:"dns_resolver,omitempty"`
	BindAddress     string   `json:"bind_address,omitempty"`
	ProxychainsConf string   `json:"proxychains_conf,omitempty"`
	ExpectedIPs     []string `json:"expected_ips,omitempty"`
	Runtime         string   `json:"runtime"`
	Image           string   `json:"image,omitempty"`
	Network         string   `json:"network,omitempty"`
}

// EgressProbeResult is an observed answer, not the configuration that was sent.
type EgressProbeResult struct {
	Verified   bool
	Method     string
	ObservedIP string
	Detail     string
}

// EgressProbeRunnerFunc is the injectable probe implementation.
type EgressProbeRunnerFunc func(ctx context.Context, snapshot EgressProbeSnapshot) EgressProbeResult

// EgressProbeRunner is replaceable so tests can exercise recording without a
// live network; production uses defaultEgressProbe.
var EgressProbeRunner EgressProbeRunnerFunc = defaultEgressProbe

const egressProbeURL = "https://ifconfig.me"

// ProbeEgress asks the actual execution boundary for its public IP.
func ProbeEgress(ctx context.Context, snapshot EgressProbeSnapshot) EgressProbeResult {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return EgressProbeRunner(ctx, snapshot)
}

func defaultEgressProbe(ctx context.Context, snapshot EgressProbeSnapshot) EgressProbeResult {
	runtime := strings.ToLower(strings.TrimSpace(snapshot.Runtime))
	if runtime == "docker" {
		return dockerEgressProbe(ctx, snapshot)
	}
	return hostEgressProbe(ctx, snapshot)
}

func hostEgressProbe(ctx context.Context, snapshot EgressProbeSnapshot) EgressProbeResult {
	name := "curl"
	args := []string{"-sS", "--max-time", "10"}
	method := "host-curl-direct"
	if conf := strings.TrimSpace(snapshot.ProxychainsConf); conf != "" {
		name = "proxychains4"
		args = []string{"-f", conf, "curl", "-sS", "--max-time", "10"}
		method = "host-proxychains-curl"
	} else if proxy := strings.TrimSpace(snapshot.ProxyURL); proxy != "" {
		args = append(args, "--proxy", proxy)
		method = "host-curl-proxy"
	}
	if bind := strings.TrimSpace(snapshot.BindAddress); bind != "" && method != "host-proxychains-curl" {
		args = append(args, "--interface", bind)
	}
	args = append(args, egressProbeURL)
	return runEgressProbe(ctx, method, name, args)
}

func dockerEgressProbe(ctx context.Context, snapshot EgressProbeSnapshot) EgressProbeResult {
	image := strings.TrimSpace(snapshot.Image)
	if image == "" {
		return EgressProbeResult{Method: "docker-curl", Detail: "no container image was pinned with the execution"}
	}
	network := strings.TrimSpace(snapshot.Network)
	if network == "" {
		network = "host"
	}
	args := []string{"run", "--rm", "--network", network}
	if proxy := strings.TrimSpace(snapshot.ProxyURL); proxy != "" {
		for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
			args = append(args, "-e", key+"="+proxy)
		}
	}
	args = append(args, image, "curl", "-sS", "--max-time", "10", egressProbeURL)
	return runEgressProbe(ctx, "docker-curl", "docker", args)
}

func runEgressProbe(ctx context.Context, method, name string, args []string) EgressProbeResult {
	cmd := commandBuilder(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		detail := err.Error()
		if text != "" {
			detail += ": " + truncateProbe(text, 400)
		}
		return EgressProbeResult{Method: method, Detail: detail}
	}
	line := strings.Split(text, "\n")[0]
	ip := strings.TrimSpace(line)
	if net.ParseIP(ip) == nil {
		return EgressProbeResult{Method: method, Detail: "probe output is not an IP address: " + truncateProbe(text, 400)}
	}
	return EgressProbeResult{Verified: true, Method: method, ObservedIP: ip}
}

func truncateProbe(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "…"
}

// EgressProbeCommand is exported for tests and diagnostics: it describes what
// verification would run without executing it.
func EgressProbeCommand(snapshot EgressProbeSnapshot) (string, []string, error) {
	runtime := strings.ToLower(strings.TrimSpace(snapshot.Runtime))
	if runtime == "docker" {
		if strings.TrimSpace(snapshot.Image) == "" {
			return "", nil, fmt.Errorf("docker verification requires an image")
		}
		network := strings.TrimSpace(snapshot.Network)
		if network == "" {
			network = "host"
		}
		args := []string{"run", "--rm", "--network", network}
		if proxy := strings.TrimSpace(snapshot.ProxyURL); proxy != "" {
			for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
				args = append(args, "-e", key+"="+proxy)
			}
		}
		args = append(args, snapshot.Image, "curl", "-sS", "--max-time", "10", egressProbeURL)
		return "docker", args, nil
	}
	if conf := strings.TrimSpace(snapshot.ProxychainsConf); conf != "" {
		return "proxychains4", []string{"-f", conf, "curl", "-sS", "--max-time", "10", egressProbeURL}, nil
	}
	args := []string{"-sS", "--max-time", "10"}
	if proxy := strings.TrimSpace(snapshot.ProxyURL); proxy != "" {
		args = append(args, "--proxy", proxy)
	}
	if bind := strings.TrimSpace(snapshot.BindAddress); bind != "" {
		args = append(args, "--interface", bind)
	}
	args = append(args, egressProbeURL)
	return "curl", args, nil
}
