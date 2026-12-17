// Package sandbox builds argument lists for hardened `docker run` commands.
// It only constructs argv; it never executes anything.
package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Options describes a sandboxed container run.
type Options struct {
	Image   string // image reference; no whitespace, must not start with "-"
	Network string // "host", "none" or "bridge"
	// BridgeNetwork is the Docker network name used when Network is "bridge".
	BridgeNetwork string
	CapAdd        []string // capabilities to add, each ^[A-Z_]+$
	Memory        string   // ^[0-9]+[kmg]$
	PidsLimit     int      // 1..4096
	WorkDir       string   // absolute, existing directory, mounted at /work
	Argv          []string // command and args, passed as separate entries
	// SharedDir, when non-empty, is bind-mounted read-write at the same
	// absolute path inside the container and used as the working directory.
	SharedDir string
	// SharedRoot is the directory SharedDir must be inside (required with SharedDir).
	SharedRoot string
	// ReadOnlyDir, when non-empty, is additionally bind-mounted READ-ONLY at the same absolute path (used for the
	// conversation's shared/ directory that peers publish into). It is validated like SharedDir against
	// ReadOnlyRoot (the workspace) including symlink resolution.
	ReadOnlyDir  string
	ReadOnlyRoot string
	// ToolsDir, when non-empty, is an absolute existing directory bind-mounted
	// read-write at toolsMount. It is prepended to PATH so tools the agent
	// installs there shadow the baked-in ones.
	ToolsDir string
	// Env is forwarded into the container as docker -e KEY=VALUE entries.
	Env map[string]string
	// EnvFile is passed to docker as --env-file, keeping credential-bearing
	// values out of the process argument list.
	EnvFile string
	// SharedDirTarget / ReadOnlyDirTarget are the in-container paths when they differ from the host source
	// (broker path mapping: the app's /app/data/... is the host's <repo>/data/...). Empty = same as the dir.
	SharedDirTarget   string
	ReadOnlyDirTarget string
	// User ("uid:gid") overrides the default host uid:gid used with ToolsDir. Empty keeps the default.
	// The broker sets it from its configured identity; the direct path leaves it empty.
	User string
	// TTY adds docker's own -t right after "run".
	TTY bool
	// Name and Labels are used by the broker to track and cancel containers. Empty on the direct path.
	Name   string
	Labels map[string]string
	// PathMaps translate app-view mount sources (e.g. /app/data/...) to the host daemon's
	// paths (<repo>/data/...) when the app runs inside a container that talks to the host
	// docker socket. Container-side targets are unchanged. Empty = no translation.
	PathMaps []PathMap
}

// toolsMount is where ToolsDir appears inside the container.
const toolsMount = "/opt/tools/local"

var (
	envKeyRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	capRe      = regexp.MustCompile(`^[A-Z_]+$`)
	memRe      = regexp.MustCompile(`^[0-9]+[kmg]$`)
	labelKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	netNameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
)

const shellMeta = ";|&$`<>(){}*?'\"\\"

var deniedRoots = []string{"/", "/etc", "/var", "/proc", "/sys", "/dev", "/var/run", "/root"}

// deniedHomeSubdirs are sensitive folders under the home directory.
var deniedHomeSubdirs = []string{".ssh", ".gnupg", ".aws", ".config", ".docker", ".kube", ".claude", ".cache"}

func within(p, root string) bool {
	if p == root {
		return true
	}
	if root == "/" {
		return false // "/" matches by equality only
	}
	return strings.HasPrefix(p, root+"/")
}

func validateWorkDir(w string) error {
	if !filepath.IsAbs(w) {
		return errors.New("sandbox: WorkDir must be an absolute path")
	}
	if strings.ContainsRune(w, 0) || strings.ContainsAny(w, ",:") {
		return errors.New("sandbox: WorkDir contains forbidden characters")
	}
	clean := filepath.Clean(w)
	st, err := os.Stat(clean)
	if err != nil {
		return fmt.Errorf("sandbox: WorkDir: %w", err)
	}
	if !st.IsDir() {
		return errors.New("sandbox: WorkDir is not a directory")
	}
	real, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return fmt.Errorf("sandbox: WorkDir: %w", err)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return errors.New("sandbox: cannot determine home directory")
	}
	homes := []string{filepath.Clean(home)}
	if rh, err := filepath.EvalSymlinks(home); err == nil && rh != homes[0] {
		homes = append(homes, rh)
	}
	for _, cand := range []string{clean, real} {
		for _, r := range deniedRoots {
			if within(cand, r) {
				return fmt.Errorf("sandbox: WorkDir %q is not allowed (under %q)", w, r)
			}
		}
		for _, h := range homes {
			if cand == h {
				return fmt.Errorf("sandbox: WorkDir %q is the home directory", w)
			}
			for _, sub := range deniedHomeSubdirs {
				if within(cand, filepath.Join(h, sub)) {
					return fmt.Errorf("sandbox: WorkDir %q is not allowed (under %q)", w, filepath.Join(h, sub))
				}
			}
		}
	}
	return nil
}

func validateSharedDir(dir, root string) error {
	if root == "" {
		return errors.New("sandbox: SharedRoot must be set when SharedDir is set")
	}
	for _, p := range []string{dir, root} {
		if !filepath.IsAbs(p) {
			return errors.New("sandbox: SharedDir and SharedRoot must be absolute paths")
		}
		if strings.ContainsRune(p, 0) || strings.ContainsAny(p, ",:") {
			return errors.New("sandbox: SharedDir contains forbidden characters")
		}
		if filepath.Clean(p) != p {
			return errors.New("sandbox: SharedDir must be a clean path")
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == ".." {
				return errors.New("sandbox: SharedDir must not contain '..'")
			}
		}
	}
	st, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("sandbox: SharedDir: %w", err)
	}
	if !st.IsDir() {
		return errors.New("sandbox: SharedDir is not a directory")
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return errors.New("sandbox: SharedDir is not inside SharedRoot")
	}
	// Symlinks must not lead out of the root.
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return fmt.Errorf("sandbox: SharedDir: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("sandbox: SharedRoot: %w", err)
	}
	rel, err = filepath.Rel(realRoot, realDir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return errors.New("sandbox: SharedDir resolves outside SharedRoot")
	}
	return nil
}

// defaultPath mirrors the image's PATH without the installable tools dir.
// /opt/tools/venv/bin comes before /usr/bin so bare `python3` resolves to the
// tools venv (which carries httpx and the pip-installed scanner tools).
const defaultPath = "/usr/local/sbin:/usr/local/bin:/opt/tools/bin:/opt/tools/venv/bin:/usr/sbin:/usr/bin:/sbin:/bin"

func validateToolsDir(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("sandbox: ToolsDir must be a clean absolute path")
	}
	if strings.ContainsRune(dir, 0) || strings.ContainsAny(dir, ",:") {
		return errors.New("sandbox: ToolsDir contains forbidden characters")
	}
	st, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("sandbox: ToolsDir: %w", err)
	}
	if !st.IsDir() {
		return errors.New("sandbox: ToolsDir is not a directory")
	}
	return nil
}

// translateMountSource applies the longest matching PathMap to a mount source path.
// It is a no-op when no map matches or PathMaps is empty.
func translateMountSource(path string, maps []PathMap) string {
	best := -1
	for i, m := range maps {
		if inside(path, m.App) && (best < 0 || len(m.App) > len(maps[best].App)) {
			best = i
		}
	}
	if best < 0 {
		return path
	}
	return filepath.Join(maps[best].Host, strings.TrimPrefix(path, maps[best].App))
}

func validatePathMaps(maps []PathMap) error {
	for _, m := range maps {
		for _, p := range []string{m.App, m.Host} {
			if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || strings.ContainsAny(p, ":\x00") {
				return fmt.Errorf("sandbox: PathMap %q must be a clean absolute non-root path", p)
			}
		}
	}
	return nil
}

// BuildRunArgs returns the argv (excluding the "docker" binary itself) for a
// hardened `docker run`. It runs nothing.
func BuildRunArgs(o Options) ([]string, error) {
	if o.Image == "" {
		return nil, errors.New("sandbox: empty Image")
	}
	if strings.HasPrefix(o.Image, "-") {
		return nil, errors.New("sandbox: Image must not start with '-'")
	}
	if strings.IndexFunc(o.Image, unicode.IsSpace) >= 0 || strings.ContainsRune(o.Image, 0) {
		return nil, errors.New("sandbox: Image contains whitespace")
	}
	netArg := o.Network
	switch o.Network {
	case "host", "none":
	case "bridge":
		if o.BridgeNetwork == "" {
			return nil, errors.New("sandbox: BridgeNetwork must not be empty when Network is bridge")
		}
		if !netNameRe.MatchString(o.BridgeNetwork) {
			return nil, errors.New("sandbox: BridgeNetwork must match ^[a-z0-9][a-z0-9_.-]{0,62}$")
		}
		netArg = o.BridgeNetwork
	default:
		return nil, errors.New(`sandbox: Network must be "host", "none" or "bridge"`)
	}
	if !memRe.MatchString(o.Memory) {
		return nil, errors.New("sandbox: Memory must match ^[0-9]+[kmg]$")
	}
	if o.PidsLimit < 1 || o.PidsLimit > 4096 {
		return nil, errors.New("sandbox: PidsLimit must be 1..4096")
	}
	if err := validatePathMaps(o.PathMaps); err != nil {
		return nil, err
	}
	if err := validateWorkDir(o.WorkDir); err != nil {
		return nil, err
	}
	if o.SharedDir != "" {
		if err := validateSharedDir(o.SharedDir, o.SharedRoot); err != nil {
			return nil, err
		}
	}
	if o.ReadOnlyDir != "" {
		if err := validateSharedDir(o.ReadOnlyDir, o.ReadOnlyRoot); err != nil {
			return nil, fmt.Errorf("read-only mount: %w", err)
		}
	}
	if o.ToolsDir != "" {
		if err := validateToolsDir(o.ToolsDir); err != nil {
			return nil, err
		}
	}
	if len(o.Argv) == 0 {
		return nil, errors.New("sandbox: empty Argv")
	}
	for _, a := range o.Argv {
		if strings.ContainsRune(a, 0) {
			return nil, errors.New("sandbox: Argv element contains NUL byte")
		}
	}
	a0 := o.Argv[0]
	if a0 == "" || strings.Contains(a0, "/") ||
		strings.IndexFunc(a0, unicode.IsSpace) >= 0 || strings.ContainsAny(a0, shellMeta) {
		return nil, errors.New("sandbox: Argv[0] contains forbidden characters")
	}
	for _, c := range o.CapAdd {
		if strings.ContainsRune(c, 0) {
			return nil, errors.New("sandbox: CapAdd element contains NUL byte")
		}
		if !capRe.MatchString(c) {
			return nil, fmt.Errorf("sandbox: invalid capability %q", c)
		}
	}

	sharedTarget, roTarget := o.SharedDir, o.ReadOnlyDir
	if o.SharedDirTarget != "" {
		sharedTarget = o.SharedDirTarget
	}
	if o.ReadOnlyDirTarget != "" {
		roTarget = o.ReadOnlyDirTarget
	}
	for _, tgt := range []string{o.SharedDirTarget, o.ReadOnlyDirTarget} {
		if tgt != "" && (!filepath.IsAbs(tgt) || filepath.Clean(tgt) != tgt || strings.ContainsAny(tgt, ",:\x00")) {
			return nil, errors.New("sandbox: mount target must be a clean absolute path")
		}
	}
	workdirArg := "/work"
	if o.SharedDir != "" {
		workdirArg = sharedTarget
	}
	userArg := o.User
	if userArg == "" {
		userArg = fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	}
	args := []string{"run"}
	if o.TTY {
		args = append(args, "-t")
	}
	args = append(args,
		"--rm", "--read-only",
		"--tmpfs", "/tmp",
		"--env", "HOME=/tmp",
		"--security-opt", "no-new-privileges",
		"--cap-drop", "ALL",
	)
	for _, c := range o.CapAdd {
		args = append(args, "--cap-add", c)
	}
	if o.Name != "" {
		args = append(args, "--name", o.Name)
	}
	labelKeys := make([]string, 0, len(o.Labels))
	for k := range o.Labels {
		labelKeys = append(labelKeys, k)
	}
	sort.Strings(labelKeys)
	for _, k := range labelKeys {
		v := o.Labels[k]
		if !labelKeyRe.MatchString(k) || strings.ContainsAny(v, "\r\n\x00") {
			return nil, fmt.Errorf("sandbox: invalid label %q", k)
		}
		args = append(args, "--label", k+"="+v)
	}
	args = append(args,
		"--memory", o.Memory,
		"--pids-limit", fmt.Sprint(o.PidsLimit),
		"--network", netArg,
		"--volume", translateMountSource(filepath.Clean(o.WorkDir), o.PathMaps)+":/work:rw",
	)
	if o.SharedDir != "" {
		args = append(args, "--volume", translateMountSource(filepath.Clean(o.SharedDir), o.PathMaps)+":"+sharedTarget+":rw")
	}
	if o.ReadOnlyDir != "" {
		args = append(args, "--volume", translateMountSource(filepath.Clean(o.ReadOnlyDir), o.PathMaps)+":"+roTarget+":ro")
	}
	if o.ToolsDir != "" {
		args = append(args,
			"--volume", translateMountSource(filepath.Clean(o.ToolsDir), o.PathMaps)+":"+toolsMount+":rw",
			"--env", "PATH="+toolsMount+"/bin:"+defaultPath,
			"--env", "PIPX_HOME="+toolsMount+"/pipx",
			"--env", "PIPX_BIN_DIR="+toolsMount+"/bin",
			"--env", "GEM_HOME="+toolsMount+"/gems",
			"--env", "GOBIN="+toolsMount+"/bin",
			"--env", "GOPATH="+toolsMount+"/gopath",
			"--env", "GOCACHE=/tmp/go-build",
			// Host UID/GID so installed files belong to the user running the app.
			"--user", userArg,
		)
	}
	envKeys := make([]string, 0, len(o.Env))
	for k := range o.Env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	for _, k := range envKeys {
		if !envKeyRe.MatchString(k) {
			return nil, fmt.Errorf("sandbox: invalid env key %q", k)
		}
		v := o.Env[k]
		if strings.ContainsRune(v, 0) || strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("sandbox: env %s contains a newline or NUL", k)
		}
		args = append(args, "--env", k+"="+v)
	}
	if envFile := strings.TrimSpace(o.EnvFile); envFile != "" {
		if strings.ContainsAny(envFile, "\r\n\x00") {
			return nil, fmt.Errorf("sandbox: env file path contains a newline or NUL")
		}
		args = append(args, "--env-file", translateMountSource(envFile, o.PathMaps))
	}
	args = append(args,
		"--workdir", workdirArg,
		o.Image,
	)
	args = append(args, o.Argv...)
	return args, nil
}
