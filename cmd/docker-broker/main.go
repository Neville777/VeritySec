// Command docker-broker is the sandbox broker: the only process that holds docker.sock. It exposes one
// narrow operation ("run a sandboxed tool container") and enforces VeritySec's sandbox policy on it.
//
//	docker-broker serve        [flags]   run the broker (default)
//	docker-broker client-run   [flags]   helper used by the app: send one run request, stream its output
//	docker-broker healthcheck  [flags]   exit 0 when the broker answers /v1/healthz
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"veritysec/internal/sandbox"
	"veritysec/internal/sandbox/brokerclient"
	"veritysec/internal/sandbox/brokerserver"
)

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "serve":
		os.Exit(serve(args))
	case brokerclient.HelperSubcommand:
		os.Exit(clientRun(args))
	case "healthcheck":
		os.Exit(healthcheck(args))
	default:
		fmt.Fprintf(os.Stderr, "docker-broker: unknown command %q\n", cmd)
		os.Exit(2)
	}
}

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

func serve(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	sock := fs.String("socket", "/run/veritysec-broker/broker.sock", "unix socket path")
	sockGroup := fs.String("socket-group", "", "group (name or gid) that owns the socket; empty = process group")
	sockMode := fs.String("socket-mode", "0660", "socket file mode")
	tcp := fs.String("listen-tcp", "", "optional loopback TCP address, e.g. 127.0.0.1:8799")
	tokenFile := fs.String("token-file", "", "file with bearer token(s), one per line, optional id:token (required)")
	auditPath := fs.String("audit-log", "/var/log/veritysec-broker/audit.jsonl", "JSON lines audit log")
	var images, roots, caps, bridges listFlag
	fs.Var(&images, "allow-image", "allowed image ref or digest (repeatable/comma list); default veritysec-tools:latest")
	fs.Var(&roots, "allow-root", "allowed host root for mounts (repeatable/comma list; required)")
	fs.Var(&caps, "allow-cap", "capability that may be added (default none)")
	fs.Var(&bridges, "allow-bridge-network", "docker network allowed with network=bridge (default veritysec-tools)")
	var pathMaps listFlag
	fs.Var(&pathMaps, "path-map", "APP=HOST prefix translation: the app sees /app/data, the host path is HOST (repeatable); HOST must be mounted at the same path in the broker")
	hostNet := fs.Bool("allow-host-network", false, "permit network=host")
	maxMem := fs.String("max-memory", "4g", "memory cap")
	maxPids := fs.Int("max-pids", 1024, "pids-limit cap")
	maxTimeout := fs.Int("max-timeout", 7200, "timeout cap, seconds")
	uid := fs.Int("uid", os.Getuid(), "uid containers may run as (the app's uid)")
	gid := fs.Int("gid", os.Getgid(), "gid containers may run as (the app's gid)")
	maxConc := fs.Int("max-concurrent", 16, "max concurrent runs")
	dockerBin := fs.String("docker", "docker", "docker CLI binary")
	_ = fs.Parse(args)

	fail := func(f string, a ...any) int { fmt.Fprintf(os.Stderr, "docker-broker: "+f+"\n", a...); return 1 }
	if *tokenFile == "" {
		return fail("-token-file is required")
	}
	raw, err := os.ReadFile(*tokenFile)
	if err != nil {
		return fail("read token file: %v", err)
	}
	tokens := brokerserver.ParseTokens(raw)
	if len(tokens) == 0 {
		return fail("token file has no usable token (min 16 chars)")
	}
	if len(images) == 0 {
		images = listFlag{"veritysec-tools:latest"}
	}
	if len(bridges) == 0 {
		bridges = listFlag{"veritysec-tools"}
	}
	mem, err := sandbox.ParseMemoryBytes(*maxMem)
	if err != nil {
		return fail("-max-memory: %v", err)
	}
	pol := &sandbox.Policy{Images: images, Roots: roots, CapAdd: caps, BridgeNetworks: bridges,
		AllowHostNetwork: *hostNet, MaxMemoryBytes: mem, MaxPids: *maxPids, MaxTimeoutSecs: *maxTimeout,
		User: fmt.Sprintf("%d:%d", *uid, *gid)}
	for _, pm := range pathMaps {
		app, host, ok := strings.Cut(pm, "=")
		if !ok {
			return fail("-path-map %q: want APP=HOST", pm)
		}
		pol.PathMaps = append(pol.PathMaps, sandbox.PathMap{App: app, Host: host})
	}
	if err := pol.Init(); err != nil {
		return fail("%v", err)
	}
	if err := os.MkdirAll(filepath.Dir(*auditPath), 0o750); err != nil {
		return fail("audit dir: %v", err)
	}
	af, err := os.OpenFile(*auditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return fail("audit log: %v", err)
	}
	defer af.Close()

	srv := &brokerserver.Server{Policy: pol, Docker: brokerserver.CLI{Bin: *dockerBin}, Tokens: tokens, Audit: af, MaxConcurrent: *maxConc}
	h := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}

	var listeners []net.Listener
	ul, err := listenUnix(*sock, *sockMode, *sockGroup)
	if err != nil {
		return fail("%v", err)
	}
	listeners = append(listeners, ul)
	if *tcp != "" {
		host, _, err := net.SplitHostPort(*tcp)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() {
			return fail("-listen-tcp must be a loopback ip:port")
		}
		tl, err := net.Listen("tcp", *tcp)
		if err != nil {
			return fail("%v", err)
		}
		listeners = append(listeners, tl)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, len(listeners))
	for _, l := range listeners {
		go func(l net.Listener) { errc <- h.Serve(l) }(l)
	}
	fmt.Fprintf(os.Stderr, "docker-broker: listening on %s (images=%v roots=%v caps=%v host_network=%v)\n", *sock, images, roots, caps, *hostNet)
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return fail("serve: %v", err)
		}
	}
	sc, c := context.WithTimeout(context.Background(), 5*time.Second)
	defer c()
	_ = h.Shutdown(sc)
	_ = os.Remove(*sock)
	return 0
}

func listenUnix(path, mode, group string) (net.Listener, error) {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		_ = os.Remove(path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	old := syscall.Umask(0o117)
	l, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	m, err := strconv.ParseUint(mode, 8, 32)
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("bad -socket-mode: %w", err)
	}
	if err := os.Chmod(path, os.FileMode(m)); err != nil {
		l.Close()
		return nil, err
	}
	if group != "" {
		gid, err := strconv.Atoi(group)
		if err != nil {
			g, gerr := user.LookupGroup(group)
			if gerr != nil {
				l.Close()
				return nil, gerr
			}
			gid, _ = strconv.Atoi(g.Gid)
		}
		if err := os.Chown(path, -1, gid); err != nil {
			l.Close()
			return nil, fmt.Errorf("chown socket: %w", err)
		}
	}
	return l, nil
}

func clientRun(args []string) int {
	fs := flag.NewFlagSet("client-run", flag.ExitOnError)
	sock := fs.String("socket", "", "broker socket")
	tokenFile := fs.String("token-file", "", "token file")
	reqB64 := fs.String("request-b64", "", "base64 JSON sandbox request")
	tty := fs.Bool("tty", false, "allocate a tty in the container (PTY retry)")
	_ = fs.Parse(args)
	raw, err := base64.StdEncoding.DecodeString(*reqB64)
	var req sandbox.Request
	if err == nil {
		err = json.Unmarshal(raw, &req)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "docker-broker: bad request:", err)
		return brokerclient.ExitDenied
	}
	if *tty {
		req.TTY = true
	}
	c, err := brokerclient.New(*sock, *tokenFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "docker-broker:", err)
		return brokerclient.ExitBrokerUnavailable
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	code, err := c.Run(ctx, req, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "docker-broker:", err)
		if code == 0 {
			code = brokerclient.ExitBrokerUnavailable
		}
	}
	return code
}

func healthcheck(args []string) int {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)
	sock := fs.String("socket", "/run/veritysec-broker/broker.sock", "broker socket")
	tokenFile := fs.String("token-file", "", "token file")
	_ = fs.Parse(args)
	c, err := brokerclient.New(*sock, *tokenFile)
	if err == nil {
		err = c.Ping(context.Background())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
