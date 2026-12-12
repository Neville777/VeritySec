// Package brokerserver is the policy-enforcing HTTP server behind cmd/docker-broker. It never forwards raw
// docker arguments: every run is built by sandbox.Policy (which calls sandbox.BuildRunArgs).
package brokerserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"veritysec/internal/sandbox"
	"veritysec/internal/sandbox/brokerclient"
)

// DockerExec is the only way the broker touches docker; tests inject a fake.
type DockerExec interface {
	// Run executes `docker <args>` streaming output, returning the process exit code.
	Run(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error)
	// Remove force-removes a container by name (used on cancel/timeout). Errors are ignored by callers.
	Remove(ctx context.Context, name string) error
	// ImageExists reports whether the image is present locally.
	ImageExists(ctx context.Context, ref string) (bool, error)
}

// CLI runs the real docker binary.
type CLI struct{ Bin string }

func (c CLI) bin() string {
	if c.Bin != "" {
		return c.Bin
	}
	return "docker"
}

func (c CLI) Run(ctx context.Context, args []string, stdout, stderr io.Writer) (int, error) {
	cmd := exec.CommandContext(ctx, c.bin(), args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() >= 0 {
		return ee.ExitCode(), nil
	}
	return 0, err
}

func (c CLI) Remove(ctx context.Context, name string) error {
	return exec.CommandContext(ctx, c.bin(), "rm", "-f", "-v", name).Run()
}

func (c CLI) ImageExists(ctx context.Context, ref string) (bool, error) {
	err := exec.CommandContext(ctx, c.bin(), "image", "inspect", "--format", "{{.Id}}", ref).Run()
	if err == nil {
		return true, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return false, nil
	}
	return false, err
}

// Token is one accepted bearer token.
type Token struct {
	ID    string
	Value string
}

// ParseTokens parses a token file: one token per line, optionally "id:token"; '#' comments allowed.
func ParseTokens(data []byte) []Token {
	var out []Token
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, val := "", line
		if i := strings.Index(line, ":"); i > 0 {
			id, val = line[:i], line[i+1:]
		}
		if len(val) < 16 {
			continue // refuse weak tokens
		}
		if id == "" {
			sum := sha256.Sum256([]byte(val))
			id = hex.EncodeToString(sum[:4])
		}
		out = append(out, Token{ID: id, Value: val})
	}
	return out
}

// Server is the broker HTTP handler.
type Server struct {
	Policy        *sandbox.Policy
	Docker        DockerExec
	Tokens        []Token
	Audit         io.Writer // JSON lines; nil disables (tests)
	MaxConcurrent int

	mu     sync.Mutex
	runs   map[string]*run
	auditM sync.Mutex
}

type run struct {
	stop context.CancelCauseFunc
}

var (
	errCancelled = errors.New("cancelled")
	errTimeout   = errors.New("timeout")
)

// Handler returns the routes.
func (s *Server) Handler() http.Handler {
	if s.runs == nil {
		s.runs = map[string]*run{}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/healthz", s.healthz)
	mux.HandleFunc("GET /v1/image", s.auth(s.image))
	mux.HandleFunc("POST /v1/run", s.auth(s.run))
	mux.HandleFunc("DELETE /v1/run/{id}", s.auth(s.cancelRun))
	return mux
}

func (s *Server) lookup(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(h, "Bearer ")
	if !ok || tok == "" {
		return "", false
	}
	found := ""
	for _, t := range s.Tokens {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(t.Value)) == 1 {
			found = t.ID
		}
	}
	return found, found != ""
}

func (s *Server) auth(next func(w http.ResponseWriter, r *http.Request, tokenID string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.lookup(r)
		if !ok {
			s.audit(map[string]any{"event": "deny", "reason": "unauthorized", "path": r.URL.Path, "remote": r.RemoteAddr})
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r, id)
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (s *Server) audit(rec map[string]any) {
	if s.Audit == nil {
		return
	}
	rec["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	s.auditM.Lock()
	defer s.auditM.Unlock()
	_, _ = s.Audit.Write(append(b, '\n'))
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	// A presented token must be valid, so clients can use healthz to verify credentials.
	if r.Header.Get("Authorization") != "" {
		if _, ok := s.lookup(r); !ok {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (s *Server) image(w http.ResponseWriter, r *http.Request, tokenID string) {
	ref := r.URL.Query().Get("ref")
	allowed := false
	for _, i := range s.Policy.Images {
		if i == ref {
			allowed = true
		}
	}
	if !allowed {
		writeErr(w, http.StatusForbidden, fmt.Sprintf("image %q is not allowlisted", ref))
		return
	}
	ok, err := s.Docker.ImageExists(r.Context(), ref)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"present": ok})
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type frameWriter struct {
	mu sync.Mutex
	w  http.ResponseWriter
	fl http.Flusher
	n  int64
}

func (f *frameWriter) send(fr brokerclient.Frame) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, err := json.Marshal(fr)
	if err != nil {
		return err
	}
	if _, err := f.w.Write(append(b, '\n')); err != nil {
		return err
	}
	if f.fl != nil {
		f.fl.Flush()
	}
	return nil
}

type streamWriter struct {
	f    *frameWriter
	name string
}

func (s streamWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	cp := append([]byte(nil), p...)
	if err := s.f.send(brokerclient.Frame{T: "out", S: s.name, D: cp}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *Server) run(w http.ResponseWriter, r *http.Request, tokenID string) {
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	dec.DisallowUnknownFields()
	var req sandbox.Request
	if err := dec.Decode(&req); err != nil {
		s.audit(map[string]any{"event": "deny", "token": tokenID, "reason": "bad request: " + err.Error()})
		writeErr(w, http.StatusBadRequest, "bad request: "+err.Error())
		return
	}
	id := newID()
	built, err := s.Policy.Check(req, id)
	if err != nil {
		s.audit(map[string]any{"event": "deny", "token": tokenID, "reason": err.Error(), "image": req.Image,
			"mounts": mountList(req), "env_keys": len(req.Env), "argv_sha256": argvHash(req.Argv)})
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	max := s.MaxConcurrent
	if max <= 0 {
		max = 16
	}
	s.mu.Lock()
	if len(s.runs) >= max {
		s.mu.Unlock()
		s.audit(map[string]any{"event": "deny", "token": tokenID, "reason": "too many concurrent runs", "image": req.Image})
		writeErr(w, http.StatusTooManyRequests, "too many concurrent runs")
		return
	}
	// Detached from r.Context() so we can distinguish client disconnect; both cancel the container.
	ctx, stop := context.WithCancelCause(context.Background())
	s.runs[id] = &run{stop: stop}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.runs, id)
		s.mu.Unlock()
		stop(nil)
	}()

	s.audit(map[string]any{"event": "allow", "id": id, "token": tokenID, "image": req.Image, "mounts": built.Mounts,
		"argv_sha256": built.ArgvSHA256, "env_keys": len(req.Env), "env_file": req.EnvFile != "", "network": req.Network,
		"cap_add": req.CapAdd, "memory": req.Memory, "pids": req.PidsLimit, "tty": req.TTY, "timeout": built.TimeoutSecs})

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	fw := &frameWriter{w: w, fl: fl}
	if err := fw.send(brokerclient.Frame{T: "start", ID: id}); err != nil {
		return
	}

	tctx, tcancel := context.WithTimeoutCause(ctx, time.Duration(built.TimeoutSecs)*time.Second, errTimeout)
	defer tcancel()
	// Client disconnect cancels the container.
	go func() {
		select {
		case <-r.Context().Done():
			stop(errCancelled)
		case <-tctx.Done():
		}
	}()

	start := time.Now()
	code, runErr := s.Docker.Run(tctx, built.Args, streamWriter{fw, "stdout"}, streamWriter{fw, "stderr"})
	exit := brokerclient.Frame{T: "exit", Code: code}
	if cause := context.Cause(tctx); tctx.Err() != nil {
		rctx, rc := context.WithTimeout(context.Background(), 15*time.Second)
		_ = s.Docker.Remove(rctx, built.Name)
		rc()
		switch {
		case errors.Is(cause, errTimeout):
			exit.Code, exit.Err = 124, "timeout after "+fmt.Sprint(built.TimeoutSecs)+"s"
		default:
			exit.Code, exit.Err = 137, "cancelled"
		}
	} else if runErr != nil {
		exit.Code, exit.Err = brokerclient.ExitBrokerUnavailable, "docker: "+runErr.Error()
	}
	s.audit(map[string]any{"event": "exit", "id": id, "token": tokenID, "code": exit.Code, "err": exit.Err,
		"duration_ms": time.Since(start).Milliseconds()})
	_ = fw.send(exit)
}

func (s *Server) cancelRun(w http.ResponseWriter, r *http.Request, tokenID string) {
	id := r.PathValue("id")
	s.mu.Lock()
	ru := s.runs[id]
	s.mu.Unlock()
	if ru == nil {
		writeErr(w, http.StatusNotFound, "no such run")
		return
	}
	s.audit(map[string]any{"event": "cancel", "id": id, "token": tokenID})
	ru.stop(errCancelled)
	w.WriteHeader(http.StatusNoContent)
}

func argvHash(argv []string) string {
	h := sha256.New()
	for _, a := range argv {
		h.Write([]byte(a))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func mountList(r sandbox.Request) []string {
	var out []string
	for _, m := range r.Mounts {
		out = append(out, m.Host+"->"+m.Container)
	}
	return out
}
