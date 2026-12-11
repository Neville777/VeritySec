package security

import (
	"context"
	"fmt"
	"strings"

	"veritysec/internal/mcp"
)

// EgressBoundary describes where a tool actually runs, so the environment can
// pin and verify the path in the same boundary rather than on the app host.
type EgressBoundary struct {
	Runtime string // "host" or "docker"
	Image   string
	Network string
}

// EgressObserver is called once per execution with a resolved egress profile.
// A returned error refuses the execution; an unpinned execution must not run.
type EgressObserver func(ctx context.Context, toolName string, boundary EgressBoundary, egress *mcp.ResolvedEnvironment) error

func (e *Executor) SetEgressObserver(fn EgressObserver) {
	e.egressObserver = fn
}

func (e *Executor) egressBoundary() EgressBoundary {
	if e.toolExec.ContainerRuntimeEffective() == "docker" {
		return EgressBoundary{Runtime: "docker", Image: e.toolExec.DockerImage, Network: e.toolExec.Network}
	}
	return EgressBoundary{Runtime: "host"}
}

// prepareEgress checks that the tool can follow the profile, then pins the
// exact profile revision before any command runs.
func (e *Executor) prepareEgress(ctx context.Context, toolName string) error {
	egress := mcp.ResolvedEnvironmentFromContext(ctx)
	if egress == nil || strings.TrimSpace(egress.ID) == "" || strings.TrimSpace(egress.EgressProfile) == "" {
		return nil
	}
	network := ""
	if config, ok := e.toolIndex[toolName]; ok && config != nil {
		network = strings.TrimSpace(config.Network)
	}
	if err := egressCompatibilityError(toolName, network, egress, e.egressBoundary(), e.toolExec.Network); err != nil {
		return err
	}
	if e.egressObserver == nil {
		return nil
	}
	executionID := strings.TrimSpace(mcp.MCPExecutionIDFromContext(ctx))
	if executionID == "" {
		return nil
	}
	if err := e.egressObserver(ctx, toolName, e.egressBoundary(), egress); err != nil {
		return fmt.Errorf("egress profile could not be pinned: %w", err)
	}
	return nil
}

func egressCompatibilityError(toolName, network string, egress *mcp.ResolvedEnvironment, boundary EgressBoundary, sandboxNetwork string) error {
	network = strings.ToLower(strings.TrimSpace(network))
	switch network {
	case "", "any", "tcp_proxy", "raw_socket":
	default:
		return fmt.Errorf("tool %s declares unknown network mode %q", toolName, network)
	}
	if egress.EgressProxy != "" && network == "raw_socket" && egress.EgressProxychains == "" {
		return fmt.Errorf("tool %s uses raw sockets; a proxy profile needs proxychains_conf before it can be enforced", toolName)
	}
	if boundary.Runtime == "docker" && strings.EqualFold(strings.TrimSpace(sandboxNetwork), "none") &&
		(egress.EgressProxy != "" || egress.EgressDNS != "" || egress.EgressBind != "" || egress.EgressProxychains != "") {
		return fmt.Errorf("tool %s runs in a container with network=none; the environment egress profile cannot be reached", toolName)
	}
	return nil
}

// egressContainerEnv returns the variables forwarded into a tool container so
// the container uses the same path as the host-side command.
func egressContainerEnv(egress *mcp.ResolvedEnvironment) map[string]string {
	if egress == nil || strings.TrimSpace(egress.ID) == "" {
		return nil
	}
	env := map[string]string{}
	if proxy := strings.TrimSpace(egress.EgressProxy); proxy != "" {
		for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			env[key] = proxy
		}
		env["NO_PROXY"] = "localhost,127.0.0.1,::1"
		env["no_proxy"] = "localhost,127.0.0.1,::1"
	}
	if v := strings.TrimSpace(egress.EgressDNS); v != "" {
		env["VERITYSEC_EGRESS_DNS"] = v
	}
	if v := strings.TrimSpace(egress.EgressBind); v != "" {
		env["VERITYSEC_EGRESS_BIND"] = v
	}
	if v := strings.TrimSpace(egress.EgressProxychains); v != "" {
		env["PROXYCHAINS_CONF_FILE"] = v
	}
	env["VERITYSEC_EGRESS_PROFILE"] = egress.EgressProfile
	env["VERITYSEC_EGRESS_ENVIRONMENT"] = egress.ID
	if len(env) == 0 {
		return nil
	}
	return env
}
