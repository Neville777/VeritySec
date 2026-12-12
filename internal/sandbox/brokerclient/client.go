// Package brokerclient talks to cmd/docker-broker (HTTP over a unix socket or loopback TCP, bearer token).
package brokerclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"veritysec/internal/sandbox"
)

// Frame is one NDJSON line of the /v1/run response stream.
type Frame struct {
	T    string `json:"t"`              // "start" | "out" | "exit"
	ID   string `json:"id,omitempty"`   // start
	S    string `json:"s,omitempty"`    // out: "stdout" | "stderr"
	D    []byte `json:"d,omitempty"`    // out: data (base64 on the wire)
	Code int    `json:"code,omitempty"` // exit
	Err  string `json:"err,omitempty"`  // exit: broker-side reason (timeout, cancelled, docker failure)
}

// Exit codes the helper uses for broker-level failures (docker uses 125 for its own failures).
const (
	ExitBrokerUnavailable = 125
	ExitDenied            = 126
)

// ErrUnavailable means the broker could not be reached or authenticated.
var ErrUnavailable = errors.New("sandbox broker unavailable")

// DeniedError is returned when the broker's policy rejected the request.
type DeniedError struct{ Reason string }

func (e *DeniedError) Error() string { return "sandbox broker denied the request: " + e.Reason }

// Client is a broker client. Socket is a unix socket path or tcp://host:port.
type Client struct {
	Socket string
	Token  string
	HTTP   *http.Client
}

// New reads the token from tokenFile (never from the command line or environment).
func New(socket, tokenFile string) (*Client, error) {
	raw, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("%w: read token file: %v", ErrUnavailable, err)
	}
	tok := ""
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			tok = line
			break
		}
	}
	if i := strings.Index(tok, ":"); i > 0 { // "id:token" form (see brokerserver.ParseTokens)
		tok = tok[i+1:]
	}
	if tok == "" {
		return nil, fmt.Errorf("%w: token file is empty", ErrUnavailable)
	}
	return &Client{Socket: socket, Token: tok}, nil
}

func (c *Client) base() string {
	if strings.HasPrefix(c.Socket, "tcp://") {
		return "http://" + strings.TrimPrefix(c.Socket, "tcp://")
	}
	return "http://broker"
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	sock := c.Socket
	tr := &http.Transport{DisableKeepAlives: true}
	if !strings.HasPrefix(sock, "tcp://") {
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}
	}
	return &http.Client{Transport: tr}
}

func (c *Client) do(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base()+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return resp, nil
}

func readErr(resp *http.Response) string {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(b, &e) == nil && e.Error != "" {
		return e.Error
	}
	return strings.TrimSpace(string(b))
}

// Ping checks reachability and that the token is accepted.
func (c *Client) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resp, err := c.do(ctx, http.MethodGet, "/v1/healthz", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: healthz status %d: %s", ErrUnavailable, resp.StatusCode, readErr(resp))
	}
	return nil
}

// ImageAvailable asks the broker whether an (allowlisted) image exists on the daemon.
func (c *Client) ImageAvailable(ctx context.Context, image string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := c.do(ctx, http.MethodGet, "/v1/image?ref="+url.QueryEscape(image), nil)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("broker image check: %s", readErr(resp))
	}
	var out struct {
		Present bool `json:"present"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, err
	}
	return out.Present, nil
}

// Cancel asks the broker to stop run id.
func (c *Client) Cancel(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if resp, err := c.do(ctx, http.MethodDelete, "/v1/run/"+url.PathEscape(id), nil); err == nil {
		resp.Body.Close()
	}
}

// Run executes req and streams output into stdout/stderr (with tty the container merges both onto stdout).
// It returns the container's exit code. ctx cancellation sends DELETE /v1/run/{id} and returns ctx.Err().
// A non-nil error with code 0 means the run did not complete (denied, unavailable, broker-side timeout).
func (c *Client) Run(ctx context.Context, req sandbox.Request, stdout, stderr io.Writer) (int, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return ExitDenied, err
	}
	resp, err := c.do(ctx, http.MethodPost, "/v1/run", body)
	if err != nil {
		if ctx.Err() != nil {
			return ExitBrokerUnavailable, ctx.Err()
		}
		return ExitBrokerUnavailable, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusBadRequest:
		return ExitDenied, &DeniedError{Reason: readErr(resp)}
	case http.StatusUnauthorized:
		return ExitBrokerUnavailable, fmt.Errorf("%w: token rejected", ErrUnavailable)
	default:
		return ExitBrokerUnavailable, fmt.Errorf("%w: status %d: %s", ErrUnavailable, resp.StatusCode, readErr(resp))
	}
	var id string
	done := make(chan struct{})
	defer close(done)
	br := bufio.NewReaderSize(resp.Body, 64<<10)
	dec := json.NewDecoder(br)
	for {
		var f Frame
		if err := dec.Decode(&f); err != nil {
			if ctx.Err() != nil {
				return ExitBrokerUnavailable, ctx.Err()
			}
			return ExitBrokerUnavailable, fmt.Errorf("%w: stream ended without exit status: %v", ErrUnavailable, err)
		}
		switch f.T {
		case "start":
			id = f.ID
			go func(id string) {
				select {
				case <-ctx.Done():
					c.Cancel(id)
				case <-done:
				}
			}(f.ID)
		case "out":
			w := stdout
			if f.S == "stderr" {
				w = stderr
			}
			if w != nil {
				if _, err := w.Write(f.D); err != nil {
					c.Cancel(id)
					return ExitBrokerUnavailable, err
				}
			}
		case "exit":
			if f.Err != "" {
				return f.Code, errors.New(f.Err)
			}
			return f.Code, nil
		}
	}
}

// ---- Runner implementation: the process the executor runs is `docker-broker client-run ...` ----

// HelperSubcommand is the argv[1] that marks a broker helper process (used to rebuild with --tty).
const HelperSubcommand = "client-run"

// Runner implements sandbox.Runner by building a helper process that speaks to the broker. The helper
// streams frames to its own stdout/stderr and exits with the container's exit code, so the executor's
// existing exec.Cmd based pipeline (tee, PTY wrap, ctx kill, exit codes) is unchanged.
type Runner struct {
	Socket    string
	TokenFile string
	Helper    string // path of the docker-broker binary, default "docker-broker"
	Build     sandbox.CommandFunc
}

func (r Runner) Name() string { return "broker" }

func (r Runner) helper() string {
	if r.Helper != "" {
		return r.Helper
	}
	return "docker-broker"
}

// Command implements sandbox.Runner. Policy is NOT evaluated here (the broker is the enforcement point), but
// obviously malformed requests still fail fast on the broker with a clear message.
func (r Runner) Command(ctx context.Context, o sandbox.Options, timeoutSecs int) (*exec.Cmd, error) {
	if len(o.Env) > 0 {
		// The request travels in the helper's argv (visible in ps); values must go through EnvFile instead.
		return nil, errors.New("sandbox broker runner: inline Env is not supported, use EnvFile")
	}
	req := sandbox.RequestFromOptions(o, timeoutSecs)
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	b := r.Build
	if b == nil {
		b = exec.CommandContext
	}
	return b(ctx, r.helper(), HelperSubcommand,
		"--socket", r.Socket, "--token-file", r.TokenFile,
		"--request-b64", base64.StdEncoding.EncodeToString(raw)), nil
}

// Preflight fails closed before a run is built: helper present, token readable, broker reachable.
func (r Runner) Preflight(ctx context.Context) error {
	if _, err := exec.LookPath(r.helper()); err != nil {
		return fmt.Errorf("%w: helper %q not found: %v", ErrUnavailable, r.helper(), err)
	}
	c, err := New(r.Socket, r.TokenFile)
	if err != nil {
		return err
	}
	return c.Ping(ctx)
}
