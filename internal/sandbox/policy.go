package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// This file is the broker-side policy. It does not duplicate argument construction: a validated Request is
// converted into Options and handed to BuildRunArgs, the same function the direct docker path uses.

// ToolsMount is where a tools dir mount appears inside the container.
const ToolsMount = toolsMount

// WorkMount is where the per-run work dir appears inside the container.
const WorkMount = "/work"

// BrokerLabel is always applied to broker-started containers.
const BrokerLabel = "veritysec.broker"

// Mount is one bind mount in a broker request.
type Mount struct {
	Host      string `json:"host"`
	Container string `json:"container"`
	RO        bool   `json:"ro"`
}

// Request is the wire form of "run a sandboxed container". There are deliberately no raw docker flags. The
// Privileged/Devices/SecurityOpt/PidMode/IpcMode/UtsMode fields exist only so a request that sets them is
// rejected with a named reason (and audited) instead of being silently dropped.
type Request struct {
	Image         string            `json:"image"`
	Argv          []string          `json:"argv"`
	Env           map[string]string `json:"env,omitempty"`
	EnvFile       string            `json:"env_file,omitempty"`
	Workdir       string            `json:"workdir,omitempty"`
	Mounts        []Mount           `json:"mounts"`
	Memory        string            `json:"memory"`
	PidsLimit     int               `json:"pids_limit"`
	Network       string            `json:"network"`
	BridgeNetwork string            `json:"bridge_network,omitempty"`
	CapAdd        []string          `json:"cap_add,omitempty"`
	User          string            `json:"user,omitempty"`
	TTY           bool              `json:"tty,omitempty"`
	TimeoutSecs   int               `json:"timeout_seconds,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`

	Privileged  bool     `json:"privileged,omitempty"`
	Devices     []string `json:"devices,omitempty"`
	SecurityOpt []string `json:"security_opt,omitempty"`
	PidMode     string   `json:"pid_mode,omitempty"`
	IpcMode     string   `json:"ipc_mode,omitempty"`
	UtsMode     string   `json:"uts_mode,omitempty"`
}

// RequestFromOptions converts the app-side Options into a wire Request (client side).
func RequestFromOptions(o Options, timeoutSecs int) Request {
	r := Request{
		Image: o.Image, Argv: o.Argv, Env: o.Env, EnvFile: o.EnvFile,
		Memory: o.Memory, PidsLimit: o.PidsLimit, Network: o.Network, BridgeNetwork: o.BridgeNetwork,
		CapAdd: o.CapAdd, User: o.User, TTY: o.TTY, TimeoutSecs: timeoutSecs,
		Mounts: []Mount{{Host: o.WorkDir, Container: WorkMount}},
	}
	if o.SharedDir != "" {
		r.Mounts = append(r.Mounts, Mount{Host: o.SharedDir, Container: o.SharedDir})
	}
	if o.ReadOnlyDir != "" {
		r.Mounts = append(r.Mounts, Mount{Host: o.ReadOnlyDir, Container: o.ReadOnlyDir, RO: true})
	}
	if o.ToolsDir != "" {
		r.Mounts = append(r.Mounts, Mount{Host: o.ToolsDir, Container: toolsMount})
	}
	return r
}

// Policy is the broker's enforced allowlist.
type Policy struct {
	Images           []string // exact image refs / digests
	Roots            []string // host roots mounts must resolve inside
	CapAdd           []string // allowed capabilities (default none)
	BridgeNetworks   []string // allowed docker network names for network=bridge
	AllowHostNetwork bool
	MaxMemoryBytes   int64
	MaxPids          int
	MaxTimeoutSecs   int
	User             string // "uid:gid" containers may run as; default the broker's own
	// PathMaps translate the app's view of a path (e.g. /app/data, inside the app container) to the host path
	// the docker daemon must mount (e.g. /home/u/repo/data). The broker must see the host paths at the SAME
	// locations (bind-mounted at the same path). Container-side paths stay in the app's view.
	PathMaps []PathMap
	roots    []string
}

// PathMap maps an app-view prefix to a host prefix.
type PathMap struct{ App, Host string }

func (p *Policy) mapPath(path string) string {
	best := -1
	for i, m := range p.PathMaps {
		if inside(path, m.App) && (best < 0 || len(m.App) > len(p.PathMaps[best].App)) {
			best = i
		}
	}
	if best < 0 {
		return path
	}
	return filepath.Join(p.PathMaps[best].Host, strings.TrimPrefix(path, p.PathMaps[best].App))
}

// Built is the result of a successful policy check.
type Built struct {
	Args        []string
	Name        string
	TimeoutSecs int
	ArgvSHA256  string
	Mounts      []string
}

// deniedMountRoots may never be mounted nor contain an allowed root.
var deniedMountRoots = []string{"/", "/proc", "/sys", "/dev", "/var/run", "/run", "/etc", "/boot", "/root", "/var/lib/docker", "/var/run/docker.sock"}

var runNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)

func inside(p, root string) bool {
	if p == root {
		return true
	}
	return root != "/" && strings.HasPrefix(p, root+"/")
}

// Init validates the policy itself (roots must not be, or contain, sensitive paths) and resolves roots.
func (p *Policy) Init() error {
	if len(p.Images) == 0 {
		return errors.New("policy: no allowed images")
	}
	if len(p.Roots) == 0 {
		return errors.New("policy: no allowed mount roots")
	}
	if p.MaxMemoryBytes <= 0 || p.MaxPids <= 0 || p.MaxTimeoutSecs <= 0 {
		return errors.New("policy: memory/pids/timeout caps must be positive")
	}
	if p.User == "" {
		p.User = fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	}
	for _, m := range p.PathMaps {
		for _, x := range []string{m.App, m.Host} {
			if !filepath.IsAbs(x) || filepath.Clean(x) != x || x == "/" {
				return fmt.Errorf("policy: path map %q=%q must be clean absolute non-root paths", m.App, m.Host)
			}
		}
	}
	p.roots = nil
	for _, r := range p.Roots {
		if !filepath.IsAbs(r) || filepath.Clean(r) != r {
			return fmt.Errorf("policy: root %q must be a clean absolute path", r)
		}
		real, err := filepath.EvalSymlinks(r)
		if err != nil {
			return fmt.Errorf("policy: root %q: %w", r, err)
		}
		for _, d := range deniedMountRoots {
			if inside(real, d) || inside(d, real) {
				return fmt.Errorf("policy: root %q overlaps denied path %q", r, d)
			}
		}
		p.roots = append(p.roots, real)
	}
	return nil
}

// ParseMemoryBytes parses ^[0-9]+[kmg]$.
func ParseMemoryBytes(m string) (int64, error) {
	if !memRe.MatchString(m) {
		return 0, errors.New("memory must match ^[0-9]+[kmg]$")
	}
	n, err := strconv.ParseInt(m[:len(m)-1], 10, 64)
	if err != nil {
		return 0, err
	}
	switch m[len(m)-1] {
	case 'k':
		n <<= 10
	case 'm':
		n <<= 20
	case 'g':
		n <<= 30
	}
	if n < 0 {
		return 0, errors.New("memory overflow")
	}
	return n, nil
}

func (p *Policy) rootFor(path string) (resolved, root string, err error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", "", fmt.Errorf("mount path %q must be a clean absolute path", path)
	}
	if strings.ContainsAny(path, ",:\x00") {
		return "", "", fmt.Errorf("mount path %q contains forbidden characters", path)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", "", fmt.Errorf("mount path %q: %w", path, err)
	}
	for _, d := range deniedMountRoots {
		if d == "/" {
			if real == "/" {
				return "", "", fmt.Errorf("mount of %q is not allowed", real)
			}
			continue
		}
		if inside(real, d) {
			return "", "", fmt.Errorf("mount %q resolves under denied path %q", path, d)
		}
	}
	for _, r := range p.roots {
		if inside(real, r) {
			return real, r, nil
		}
	}
	return "", "", fmt.Errorf("mount %q is outside the allowed roots", path)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Check validates r and builds the docker argv with BuildRunArgs. id is the broker-assigned run id.
func (p *Policy) Check(r Request, id string) (*Built, error) {
	if len(p.roots) == 0 {
		return nil, errors.New("policy not initialised")
	}
	switch {
	case r.Privileged:
		return nil, errors.New("privileged containers are not allowed")
	case len(r.Devices) > 0:
		return nil, errors.New("devices are not allowed")
	case len(r.SecurityOpt) > 0:
		return nil, errors.New("security_opt overrides are not allowed (no-new-privileges is fixed)")
	case r.PidMode != "" || r.IpcMode != "" || r.UtsMode != "":
		return nil, errors.New("pid/ipc/uts namespace modes are not allowed")
	}
	if !contains(p.Images, r.Image) {
		return nil, fmt.Errorf("image %q is not allowlisted", r.Image)
	}
	switch r.Network {
	case "host":
		if !p.AllowHostNetwork {
			return nil, errors.New("host network is not allowed by the broker")
		}
	case "bridge":
		if !contains(p.BridgeNetworks, r.BridgeNetwork) {
			return nil, fmt.Errorf("bridge network %q is not allowlisted", r.BridgeNetwork)
		}
	case "none":
	default:
		return nil, fmt.Errorf("network %q is not allowed", r.Network)
	}
	mem, err := ParseMemoryBytes(r.Memory)
	if err != nil {
		return nil, err
	}
	if mem > p.MaxMemoryBytes {
		return nil, fmt.Errorf("memory %s exceeds the broker cap", r.Memory)
	}
	if r.PidsLimit < 1 || r.PidsLimit > p.MaxPids {
		return nil, fmt.Errorf("pids_limit %d outside 1..%d", r.PidsLimit, p.MaxPids)
	}
	timeout := r.TimeoutSecs
	if timeout < 0 || timeout > p.MaxTimeoutSecs {
		return nil, fmt.Errorf("timeout_seconds %d outside 0..%d", timeout, p.MaxTimeoutSecs)
	}
	if timeout == 0 {
		timeout = p.MaxTimeoutSecs
	}
	for _, c := range r.CapAdd {
		if !contains(p.CapAdd, c) {
			return nil, fmt.Errorf("capability %q is not allowed", c)
		}
	}
	if r.User != "" && r.User != p.User {
		return nil, fmt.Errorf("user %q is not allowed", r.User)
	}
	if len(r.Env) > 128 {
		return nil, errors.New("too many env vars")
	}
	envBytes := 0
	for k, v := range r.Env {
		if !envKeyRe.MatchString(k) {
			return nil, fmt.Errorf("invalid env key %q", k)
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return nil, fmt.Errorf("env %s contains a newline or NUL", k)
		}
		envBytes += len(k) + len(v)
	}
	if envBytes > 256<<10 {
		return nil, errors.New("env too large")
	}
	if len(r.Argv) > 4096 {
		return nil, errors.New("too many argv entries")
	}
	argvBytes := 0
	for _, a := range r.Argv {
		argvBytes += len(a)
	}
	if argvBytes > 1<<20 {
		return nil, errors.New("argv too large")
	}
	if len(r.Labels) > 16 {
		return nil, errors.New("too many labels")
	}
	labels := map[string]string{BrokerLabel: "1", BrokerLabel + ".id": id}
	for k, v := range r.Labels {
		if !labelKeyRe.MatchString(k) || strings.HasPrefix(k, BrokerLabel) {
			return nil, fmt.Errorf("label key %q not allowed", k)
		}
		if len(v) > 256 || strings.ContainsAny(v, "\r\n\x00") {
			return nil, fmt.Errorf("label %q value not allowed", k)
		}
		labels[k] = v
	}

	opts := Options{
		Image: r.Image, Network: r.Network, BridgeNetwork: r.BridgeNetwork, CapAdd: r.CapAdd,
		Memory: r.Memory, PidsLimit: r.PidsLimit, Argv: r.Argv, Env: r.Env,
		User: p.User, TTY: r.TTY, Labels: labels,
	}
	var mountDesc []string
	seenWork, seenShared, seenRO, seenTools := false, false, false, false
	for _, m := range r.Mounts {
		appPath := m.Host
		if !filepath.IsAbs(appPath) || filepath.Clean(appPath) != appPath {
			return nil, fmt.Errorf("mount path %q must be a clean absolute path", appPath)
		}
		m.Host = p.mapPath(appPath)
		real, root, err := p.rootFor(m.Host)
		if err != nil {
			return nil, err
		}
		// The checked, symlink-resolved path is what gets mounted for dirs whose container path is independent;
		// same-path mounts keep the caller's (already verified) spelling so the in-container path matches.
		switch {
		case m.Container == WorkMount:
			if m.RO || seenWork {
				return nil, errors.New("work mount must be read-write and appear once")
			}
			seenWork = true
			opts.WorkDir = real
		case m.Container == toolsMount:
			if m.RO || seenTools {
				return nil, errors.New("tools mount must be read-write and appear once")
			}
			seenTools = true
			opts.ToolsDir = real
		case m.Container == appPath && !m.RO:
			if seenShared {
				return nil, errors.New("only one shared read-write mount is allowed")
			}
			seenShared = true
			opts.SharedDir, opts.SharedRoot = m.Host, root
			if m.Host != appPath {
				opts.SharedDirTarget = appPath
			}
		case m.Container == appPath && m.RO:
			if seenRO {
				return nil, errors.New("only one shared read-only mount is allowed")
			}
			seenRO = true
			opts.ReadOnlyDir, opts.ReadOnlyRoot = m.Host, root
			if m.Host != appPath {
				opts.ReadOnlyDirTarget = appPath
			}
		default:
			return nil, fmt.Errorf("mount target %q is not allowed", m.Container)
		}
		mode := "rw"
		if m.RO {
			mode = "ro"
		}
		mountDesc = append(mountDesc, m.Host+"->"+m.Container+":"+mode)
	}
	if !seenWork {
		return nil, errors.New("a /work mount is required")
	}
	if r.Workdir != "" {
		want := WorkMount
		if opts.SharedDir != "" {
			want = opts.SharedDir
		}
		if opts.SharedDirTarget != "" {
			want = opts.SharedDirTarget
		}
		if r.Workdir != want {
			return nil, fmt.Errorf("workdir %q not allowed", r.Workdir)
		}
	}
	if r.EnvFile != "" {
		if !filepath.IsAbs(r.EnvFile) || filepath.Clean(r.EnvFile) != r.EnvFile {
			return nil, errors.New("env_file must be a clean absolute path")
		}
		real, _, err := p.rootFor(p.mapPath(r.EnvFile))
		if err != nil {
			return nil, fmt.Errorf("env_file: %w", err)
		}
		st, err := os.Stat(real)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 256<<10 {
			return nil, errors.New("env_file must be a regular file under 256KiB")
		}
		opts.EnvFile = real
	}
	opts.Name = "veritysec-broker-" + id
	if !runNameRe.MatchString(opts.Name) {
		return nil, errors.New("invalid run id")
	}
	args, err := BuildRunArgs(opts)
	if err != nil {
		return nil, err
	}
	sum := sha256.New()
	for _, a := range r.Argv {
		sum.Write([]byte(a))
		sum.Write([]byte{0})
	}
	sort.Strings(mountDesc)
	return &Built{Args: args, Name: opts.Name, TimeoutSecs: timeout, ArgvSHA256: hex.EncodeToString(sum.Sum(nil)), Mounts: mountDesc}, nil
}
