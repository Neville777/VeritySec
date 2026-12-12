package sandbox

import (
	"context"
	"os/exec"
)

// CommandFunc builds a process; it matches exec.CommandContext (and the executor's commandBuilder seam).
type CommandFunc func(ctx context.Context, name string, args ...string) *exec.Cmd

// Runner turns sandbox Options into the host process that executes the container. The caller keeps using
// the returned *exec.Cmd exactly as it used the `docker run` process: stdout/stderr streaming, exit code,
// ctx cancellation (kills the process) and PTY wrapping all keep working.
type Runner interface {
	// Command builds the process. timeoutSecs is the run's wall-clock limit (0 = none); the direct runner
	// ignores it because the caller enforces it with a context.
	Command(ctx context.Context, o Options, timeoutSecs int) (*exec.Cmd, error)
	// Name identifies the runner in logs ("direct" or "broker").
	Name() string
}

// DirectRunner is today's behaviour: `docker run` built by BuildRunArgs, executed with the local docker CLI
// (and therefore with access to the docker socket).
type DirectRunner struct {
	Build CommandFunc // nil = exec.CommandContext
}

func (d DirectRunner) Name() string { return "direct" }

func (d DirectRunner) Command(ctx context.Context, o Options, _ int) (*exec.Cmd, error) {
	args, err := BuildRunArgs(o)
	if err != nil {
		return nil, err
	}
	b := d.Build
	if b == nil {
		b = exec.CommandContext
	}
	return b(ctx, "docker", args...), nil
}

// SocketCallSites lists the code paths that still talk to docker.sock directly even when the broker is
// enabled (v1 covers tool execution only). Logged at startup; kept in sync with docs/security/docker-callsites.md.
var SocketCallSites = []string{
	"managed containers (internal/security/managed_containers.go)",
	"artifact-exchange sandbox manager (internal/artex/sandboxmanager.go)",
	"tool installs and tool inventory (internal/toolinstall/runtime.go)",
	"egress probe docker-curl (internal/security/egress_probe.go)",
}
