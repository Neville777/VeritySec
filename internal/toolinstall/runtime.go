package toolinstall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"veritysec/internal/sandbox"
)

// ErrInfrastructure marks an install failure caused by the execution runtime
// (sandbox validation, scratch storage, or the container runtime), rather than
// by invalid agent arguments.
var ErrInfrastructure = errors.New("tool installation infrastructure unavailable")

// Runtime says where installers run. The zero value installs on the host;
// Container routes installs into the sandbox image and stores the results in a
// persistent directory that the sandbox mounts on every run.
type Runtime struct {
	Container     bool
	Image         string
	Network       string
	BridgeNetwork string
	Memory        string
	PidsLimit     int
	CapAdd        []string
	ToolsDir      string // host directory mounted at /opt/tools/local
	WorkDir       string // host scratch dir for the installer container
	PathMaps      []sandbox.PathMap
}

var (
	rtMu sync.RWMutex
	rt   *Runtime

	invMu         sync.Mutex
	invCache      []Info
	invCacheUntil time.Time
)

// Configure installs the runtime used by Start and Inventory.
func Configure(r *Runtime) {
	rtMu.Lock()
	rt = r
	rtMu.Unlock()
	invMu.Lock()
	invCacheUntil = time.Time{}
	invMu.Unlock()
}

func currentRuntime() *Runtime {
	rtMu.RLock()
	defer rtMu.RUnlock()
	return rt
}

// InContainer reports whether installs run inside the sandbox image.
func InContainer() bool {
	r := currentRuntime()
	return r != nil && r.Container
}

func (r *Runtime) runArgs(script string) ([]string, error) {
	work := r.WorkDir
	if work == "" {
		work = os.TempDir()
	}
	if err := os.MkdirAll(work, 0o700); err != nil {
		return nil, fmt.Errorf("%w: install: scratch dir: %v", ErrInfrastructure, err)
	}
	args, err := sandbox.BuildRunArgs(sandbox.Options{
		Image:         r.Image,
		Network:       r.Network,
		BridgeNetwork: r.BridgeNetwork,
		Memory:        r.Memory,
		PidsLimit:     r.PidsLimit,
		CapAdd:        r.CapAdd,
		WorkDir:       work,
		ToolsDir:      r.ToolsDir,
		PathMaps:      r.PathMaps,
		Argv:          []string{"sh", "-c", script},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInfrastructure, err)
	}
	return args, nil
}

// containerScript builds the in-container installer command. Only table values
// are interpolated, so the script carries no user input.
func containerScript(s Spec, action string) (string, error) {
	switch s.Method {
	case MethodPipx:
		switch action {
		case "install":
			return "pipx install --force " + s.Package, nil
		case "upgrade":
			return "pipx upgrade " + s.Package, nil
		}
		return "pipx uninstall " + s.Package, nil
	case MethodGem:
		bin := sandboxToolsMount + "/bin"
		switch action {
		case "install":
			return "gem install --no-document --install-dir \"$GEM_HOME\" --bindir " + bin + " " + s.Package, nil
		case "upgrade":
			return "gem update --install-dir \"$GEM_HOME\" --bindir " + bin + " " + s.Package, nil
		}
		return "gem uninstall -x --install-dir \"$GEM_HOME\" " + s.Package, nil
	case MethodGo:
		switch action {
		case "install", "upgrade":
			return "go install " + s.pinnedPackage(), nil
		}
		return "rm -f " + sandboxToolsMount + "/bin/" + s.Command, nil
	}
	return "", fmt.Errorf("no in-container installer for method %q", s.Method)
}

// sandboxToolsMount mirrors sandbox.toolsMount.
const sandboxToolsMount = "/opt/tools/local"

// startInContainer runs the installer inside the image and returns the job.
func startInContainer(r *Runtime, s Spec, action string, job *Job) error {
	script, err := containerScript(s, action)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInfrastructure, err)
	}
	dargs, err := r.runArgs(script)
	if err != nil {
		return err
	}
	go func() {
		var buf bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "docker", dargs...)
		cmd.Stdout = &buf
		cmd.Stderr = &buf
		err := cmd.Run()
		mu.Lock()
		defer mu.Unlock()
		job.Output = tail(buf.String(), 8000)
		job.Ended = time.Now()
		if err != nil {
			job.Status = "failed"
			job.Output += "\n" + err.Error()
		} else {
			job.Status = "done"
			invMu.Lock()
			invCacheUntil = time.Time{}
			invMu.Unlock()
		}
		publish("tools.install.finished", *job)
	}()
	return nil
}

// inventoryInContainer resolves every table command inside the image.
func inventoryInContainer(r *Runtime) ([]Info, error) {
	invMu.Lock()
	if invCache != nil && time.Now().Before(invCacheUntil) {
		rows := append([]Info(nil), invCache...)
		invMu.Unlock()
		return rows, nil
	}
	invMu.Unlock()

	names := make([]string, 0, len(specs))
	for _, s := range specs {
		names = append(names, s.Command)
	}
	script := `for c in ` + strings.Join(names, " ") + `; do p=$(command -v "$c" 2>/dev/null) && echo "$c=$p"; done`
	dargs, err := r.runArgs(script)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", dargs...).Output()
	if err != nil {
		return nil, fmt.Errorf("list tools in sandbox image: %w", err)
	}
	found := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			found[k] = v
		}
	}
	rows := make([]Info, 0, len(specs))
	for _, s := range specs {
		raw, ok := found[s.Command]
		rows = append(rows, Info{
			Command:     s.Command,
			Method:      string(s.Method),
			Package:     s.Package,
			Installed:   ok,
			Installable: s.Method != MethodManual,
			Path:        raw,
		})
	}
	sortRows(rows)
	invMu.Lock()
	invCache, invCacheUntil = append([]Info(nil), rows...), time.Now().Add(20*time.Second)
	invMu.Unlock()
	return rows, nil
}
