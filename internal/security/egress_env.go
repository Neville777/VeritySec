package security

import (
	"os"
	"os/exec"
	"strings"

	"veritysec/internal/mcp"
)

// applyEgressEnv makes the environment's outbound path visible to tool
// processes. HTTP-aware tools honor the proxy variables; raw-socket tools use
// the exported profile so the agent can wrap them (for example proxychains).
func applyEgressEnv(cmd *exec.Cmd, egress *mcp.ResolvedEnvironment) {
	if cmd == nil || egress == nil || strings.TrimSpace(egress.ID) == "" {
		return
	}
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	if proxy := strings.TrimSpace(egress.EgressProxy); proxy != "" {
		for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			setCmdEnv(cmd, key, proxy)
		}
		if !cmdEnvHas(cmd, "NO_PROXY") && !cmdEnvHas(cmd, "no_proxy") {
			setCmdEnv(cmd, "NO_PROXY", "localhost,127.0.0.1,::1")
		}
	}
	if v := strings.TrimSpace(egress.EgressDNS); v != "" {
		setCmdEnv(cmd, "VERITYSEC_EGRESS_DNS", v)
	}
	if v := strings.TrimSpace(egress.EgressBind); v != "" {
		setCmdEnv(cmd, "VERITYSEC_EGRESS_BIND", v)
	}
	if v := strings.TrimSpace(egress.EgressProxychains); v != "" {
		setCmdEnv(cmd, "PROXYCHAINS_CONF_FILE", v)
	}
	setCmdEnv(cmd, "VERITYSEC_EGRESS_PROFILE", egress.EgressProfile)
	setCmdEnv(cmd, "VERITYSEC_EGRESS_ENVIRONMENT", egress.ID)
}

func cmdEnvHas(cmd *exec.Cmd, key string) bool {
	prefix := key + "="
	for _, entry := range cmd.Env {
		if strings.HasPrefix(entry, prefix) {
			return true
		}
	}
	return false
}

func setCmdEnv(cmd *exec.Cmd, key, value string) {
	prefix := key + "="
	for i, entry := range cmd.Env {
		if strings.HasPrefix(entry, prefix) {
			cmd.Env[i] = prefix + value
			return
		}
	}
	cmd.Env = append(cmd.Env, prefix+value)
}

// ConfigureShellCmdForAgentExecuteWithEgress is the exec-tool variant that also
// applies the environment's egress profile.
func ConfigureShellCmdForAgentExecuteWithEgress(cmd *exec.Cmd, egress *mcp.ResolvedEnvironment) {
	if cmd == nil {
		return
	}
	applyDefaultTerminalEnv(cmd)
	applyEgressEnv(cmd, egress)
	attachNonInteractiveStdin(cmd)
	_ = prepareShellCmdSession(cmd)
}
