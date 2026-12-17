package projectprompt

import (
	"sync/atomic"
)

var shellExecRefused atomic.Bool

// SetShellExecUnavailable records that exec/execute do not run in the current tool runtime
// (container_runtime: docker), so the prompt can steer the model to tool recipes instead.
func SetShellExecUnavailable(refused bool) { shellExecRefused.Store(refused) }

// ShellExecExecuteGuidanceSection is appended to single/multi-agent system prompts: division of labor between exec and execute (kept short).
func ShellExecExecuteGuidanceSection() string {
	if shellExecRefused.Load() {
		return dockerShellRefusedNote
	}
	return shellGuidance
}

const dockerShellRefusedNote = `Shell sandbox (container_runtime: docker): exec and execute are NOT available. Call the dedicated tool recipe for the task instead (nmap, whois, subfinder, ffuf, sqlmap, ...); tool names come from tools/, and tool_search finds one. Commands, pipes and scripts only run through a recipe's parameters, never through exec/execute. Use web_fetch only for HTTP page fetches, not as a substitute for a tool. Tip: split multi-step scans into separate recipe calls. Earlier INFRASTRUCTURE FAILURE messages in conversation history describe those earlier runs only; recheck scanner availability in the current run (for example with list_tool_installs or by calling the scanner) before reporting that Docker or scanners are unavailable. Persisted-output and conversation snapshot paths are absolute: pass them to read_file/glob/grep exactly as printed, without prefixing the workspace directory.`

const shellGuidance = `Shell (exec/execute): prefer dedicated MCP tools when available; use exec for system commands (pipes, workdir, background &); use execute for scripts inside skills/ (with read_file, skill); split multi-step scans into separate calls, do not chain multiple scanners in a single shell command. Long scripts, request bodies or payloads must first be written to the session working directory with write_file, then run as short exec/execute commands; do not embed long content in the command argument. Downloads/temp files must be written to the "session working directory" specified in the system prompt, not /tmp.`

// ShellExecExecuteGuidanceReconSuffix is an optional one-line suffix for reconnaissance sub-agents.
func ShellExecExecuteGuidanceReconSuffix() string {
	return `Prefer dedicated MCP tools such as subfinder and amass for enumeration; do not chain long exec/execute pipelines.`
}
