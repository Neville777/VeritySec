package brokerserver_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"veritysec/internal/sandbox"
	"veritysec/internal/sandbox/brokerclient"
	"veritysec/internal/sandbox/brokerserver"
)

const goodToken = "0123456789abcdef0123456789abcdef"

type fakeDocker struct {
	mu      sync.Mutex
	args    [][]string
	removed []string
	run     func(ctx context.Context, args []string, out, errw io.Writer) (int, error)
}

func (f *fakeDocker) Run(ctx context.Context, args []string, o, e io.Writer) (int, error) {
	f.mu.Lock()
	f.args = append(f.args, args)
	f.mu.Unlock()
	return f.run(ctx, args, o, e)
}
func (f *fakeDocker) Remove(_ context.Context, n string) error {
	f.mu.Lock()
	f.removed = append(f.removed, n)
	f.mu.Unlock()
	return nil
}
func (f *fakeDocker) ImageExists(_ context.Context, ref string) (bool, error) {
	return ref == "veritysec-tools:latest", nil
}
func (f *fakeDocker) removedNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.removed...)
}

type env struct {
	sock, root string
	fd         *fakeDocker
	audit      *bytes.Buffer
	client     *brokerclient.Client
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func setup(t *testing.T, maxTimeout int) (*env, *lockedBuf) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	root := filepath.Join(dir, "data")
	if err := os.MkdirAll(filepath.Join(root, "runs", "r1"), 0o755); err != nil {
		t.Fatal(err)
	}
	pol := &sandbox.Policy{Images: []string{"veritysec-tools:latest"}, Roots: []string{root}, CapAdd: []string{"NET_RAW"},
		MaxMemoryBytes: 2 << 30, MaxPids: 512, MaxTimeoutSecs: maxTimeout}
	if err := pol.Init(); err != nil {
		t.Fatal(err)
	}
	fd := &fakeDocker{}
	audit := &lockedBuf{}
	srv := &brokerserver.Server{Policy: pol, Docker: fd, Tokens: brokerserver.ParseTokens([]byte("app:" + goodToken + "\n")), Audit: audit}
	sock := filepath.Join(dir, "b.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: srv.Handler()}
	go hs.Serve(l)
	t.Cleanup(func() { hs.Close() })
	return &env{sock: sock, root: root, fd: fd, client: &brokerclient.Client{Socket: sock, Token: goodToken}}, audit
}

func (e *env) req() sandbox.Request {
	return sandbox.Request{Image: "veritysec-tools:latest", Argv: []string{"echo", "hi"}, Memory: "1g", PidsLimit: 64,
		Network: "none", TimeoutSecs: 30, Env: map[string]string{"SECRET": "s3cr3t-value"},
		Mounts: []sandbox.Mount{{Host: filepath.Join(e.root, "runs", "r1"), Container: "/work"}}}
}

func TestRoundTripStreamingAndExitCode(t *testing.T) {
	e, audit := setup(t, 100)
	e.fd.run = func(_ context.Context, _ []string, o, er io.Writer) (int, error) {
		o.Write([]byte("out1\n"))
		er.Write([]byte("err1\n"))
		o.Write([]byte("out2\n"))
		return 3, nil
	}
	var so, se bytes.Buffer
	code, err := e.client.Run(context.Background(), e.req(), &so, &se)
	if err != nil || code != 3 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if so.String() != "out1\nout2\n" || se.String() != "err1\n" {
		t.Fatalf("stdout=%q stderr=%q", so.String(), se.String())
	}
	a := audit.String()
	if !strings.Contains(a, `"event":"allow"`) || !strings.Contains(a, `"token":"app"`) || !strings.Contains(a, `"event":"exit"`) {
		t.Fatalf("audit: %s", a)
	}
	if strings.Contains(a, "s3cr3t-value") {
		t.Fatal("audit log leaked an env value")
	}
	args := strings.Join(e.fd.args[0], " ")
	if !strings.Contains(args, "SECRET=s3cr3t-value") {
		t.Fatal("env not forwarded")
	}
}

func TestZeroExitAndStderrOnlyStream(t *testing.T) {
	e, _ := setup(t, 100)
	e.fd.run = func(_ context.Context, _ []string, o, er io.Writer) (int, error) {
		er.Write([]byte("w"))
		return 0, nil
	}
	var se bytes.Buffer
	code, err := e.client.Run(context.Background(), e.req(), io.Discard, &se)
	if code != 0 || err != nil || se.String() != "w" {
		t.Fatalf("%d %v %q", code, err, se.String())
	}
}

func TestClientCancelKillsContainer(t *testing.T) {
	e, _ := setup(t, 100)
	started := make(chan struct{})
	e.fd.run = func(ctx context.Context, _ []string, o, _ io.Writer) (int, error) {
		o.Write([]byte("go\n"))
		close(started)
		<-ctx.Done()
		return 137, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := e.client.Run(ctx, e.req(), io.Discard, io.Discard); done <- err }()
	<-started
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error on cancel")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after cancel")
	}
	waitFor(t, func() bool { return len(e.fd.removedNames()) == 1 })
	if !strings.HasPrefix(e.fd.removedNames()[0], "veritysec-broker-") {
		t.Fatalf("removed %v", e.fd.removedNames())
	}
}

func TestDeleteCancelsRun(t *testing.T) {
	e, _ := setup(t, 100)
	started := make(chan struct{})
	e.fd.run = func(ctx context.Context, _ []string, _, _ io.Writer) (int, error) {
		close(started)
		<-ctx.Done()
		return 137, nil
	}
	type res struct {
		code int
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := e.client.Run(context.Background(), e.req(), io.Discard, io.Discard)
		ch <- res{c, err}
	}()
	<-started
	// Find the run id via the audit-free route: DELETE every plausible id is impossible, so read it from the container name.
	waitFor(t, func() bool { e.fd.mu.Lock(); defer e.fd.mu.Unlock(); return len(e.fd.args) == 1 })
	var name string
	for _, a := range e.fd.args[0] {
		if strings.HasPrefix(a, "veritysec-broker-") {
			name = a
		}
	}
	e.client.Cancel(strings.TrimPrefix(name, "veritysec-broker-"))
	select {
	case r := <-ch:
		if r.code != 137 || r.err == nil || !strings.Contains(r.err.Error(), "cancelled") {
			t.Fatalf("%+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no return after DELETE")
	}
}

func TestBrokerSideTimeout(t *testing.T) {
	e, _ := setup(t, 1)
	e.fd.run = func(ctx context.Context, _ []string, _, _ io.Writer) (int, error) { <-ctx.Done(); return 137, nil }
	r := e.req()
	r.TimeoutSecs = 1
	code, err := e.client.Run(context.Background(), r, io.Discard, io.Discard)
	if code != 124 || err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if len(e.fd.removedNames()) != 1 {
		t.Fatal("container not removed on timeout")
	}
}

func TestPolicyDenialOverWire(t *testing.T) {
	e, audit := setup(t, 100)
	r := e.req()
	r.Image = "evil:latest"
	code, err := e.client.Run(context.Background(), r, io.Discard, io.Discard)
	var de *brokerclient.DeniedError
	if !errors.As(err, &de) || code != brokerclient.ExitDenied || !strings.Contains(de.Reason, "not allowlisted") {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if len(e.fd.args) != 0 {
		t.Fatal("docker was invoked for a denied request")
	}
	if !strings.Contains(audit.String(), `"event":"deny"`) {
		t.Fatalf("deny not audited: %s", audit.String())
	}
}

func TestUnknownFieldsRejected(t *testing.T) {
	e, _ := setup(t, 100)
	body := `{"image":"veritysec-tools:latest","argv":["id"],"memory":"1g","pids_limit":1,"network":"none","docker_args":["--privileged"]}`
	resp := rawPost(t, e, "/v1/run", body, "Bearer "+goodToken)
	if resp != http.StatusBadRequest {
		t.Fatalf("status %d", resp)
	}
}

func rawPost(t *testing.T, e *env, path, body, auth string) int {
	t.Helper()
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", e.sock)
	}}}
	req, _ := http.NewRequest("POST", "http://broker"+path, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestAuthFailures(t *testing.T) {
	e, audit := setup(t, 100)
	for _, auth := range []string{"", "Bearer wrong-token-value-1234", "Basic " + goodToken, "Bearer "} {
		if st := rawPost(t, e, "/v1/run", "{}", auth); st != http.StatusUnauthorized {
			t.Errorf("auth %q: status %d", auth, st)
		}
	}
	bad := &brokerclient.Client{Socket: e.sock, Token: "wrong-token-value-1234"}
	if err := bad.Ping(context.Background()); !errors.Is(err, brokerclient.ErrUnavailable) {
		t.Fatalf("ping with bad token: %v", err)
	}
	if _, err := bad.Run(context.Background(), e.req(), io.Discard, io.Discard); !errors.Is(err, brokerclient.ErrUnavailable) {
		t.Fatalf("run with bad token: %v", err)
	}
	if err := e.client.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(e.fd.args) != 0 || !strings.Contains(audit.String(), "unauthorized") {
		t.Fatal("unauthorized request reached docker or was not audited")
	}
}

func TestWeakTokensIgnored(t *testing.T) {
	if got := brokerserver.ParseTokens([]byte("short\n# c\n\nid:tooshort\n")); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestImageEndpointAllowlisted(t *testing.T) {
	e, _ := setup(t, 100)
	ok, err := e.client.ImageAvailable(context.Background(), "veritysec-tools:latest")
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if _, err := e.client.ImageAvailable(context.Background(), "other:latest"); err == nil {
		t.Fatal("non-allowlisted image check should be refused")
	}
}

func TestUnreachableBrokerFailsClosed(t *testing.T) {
	c := &brokerclient.Client{Socket: filepath.Join(t.TempDir(), "missing.sock"), Token: goodToken}
	if err := c.Ping(context.Background()); !errors.Is(err, brokerclient.ErrUnavailable) {
		t.Fatalf("ping: %v", err)
	}
	code, err := c.Run(context.Background(), sandbox.Request{}, io.Discard, io.Discard)
	if !errors.Is(err, brokerclient.ErrUnavailable) || code != brokerclient.ExitBrokerUnavailable {
		t.Fatalf("code=%d err=%v", code, err)
	}
	r := brokerclient.Runner{Socket: c.Socket, TokenFile: filepath.Join(t.TempDir(), "tok"), Helper: "sh"}
	if err := r.Preflight(context.Background()); !errors.Is(err, brokerclient.ErrUnavailable) {
		t.Fatalf("preflight: %v", err)
	}
}

func TestRunnerCommandHasNoSecretsAndNoDocker(t *testing.T) {
	var gotName string
	var gotArgs []string
	r := brokerclient.Runner{Socket: "/s", TokenFile: "/t", Build: func(ctx context.Context, name string, args ...string) *exec.Cmd {
		gotName, gotArgs = name, args
		return exec.CommandContext(ctx, "true")
	}}
	o := sandbox.Options{Image: "veritysec-tools:latest", WorkDir: "/w", Argv: []string{"id"}, EnvFile: "/w/e.env", Memory: "1g", PidsLimit: 1, Network: "none"}
	cmd, err := r.Command(context.Background(), o, 10)
	if err != nil || cmd == nil {
		t.Fatal(err)
	}
	if gotName == "docker" || gotArgs[0] != brokerclient.HelperSubcommand {
		t.Fatalf("name=%q args=%v", gotName, gotArgs)
	}
	for _, a := range gotArgs {
		if strings.Contains(a, "topsecret") {
			t.Fatal("secret in argv")
		}
	}
	o.Env = map[string]string{"K": "topsecret"}
	if _, err := r.Command(context.Background(), o, 10); err == nil {
		t.Fatal("inline env must be refused (it would appear in the helper's argv)")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("condition not met")
}
