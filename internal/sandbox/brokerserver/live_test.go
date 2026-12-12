package brokerserver_test

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"veritysec/internal/sandbox"
	"veritysec/internal/sandbox/brokerclient"
	"veritysec/internal/sandbox/brokerserver"
)

// TestLiveDocker runs a real container through the broker on a temporary socket. It touches no existing
// container (it only creates, then removes, one throw-away container named veritysec-broker-<id>).
// Opt in with: VERITYSEC_BROKER_LIVE=1 [VERITYSEC_BROKER_LIVE_IMAGE=alpine:3] go test -run Live ./internal/sandbox/brokerserver
func TestLiveDocker(t *testing.T) {
	if os.Getenv("VERITYSEC_BROKER_LIVE") != "1" {
		t.Skip("set VERITYSEC_BROKER_LIVE=1 to run against the real docker daemon")
	}
	image := os.Getenv("VERITYSEC_BROKER_LIVE_IMAGE")
	if image == "" {
		image = "alpine:3"
	}
	if err := exec.Command("docker", "image", "inspect", image).Run(); err != nil {
		t.Skipf("image %s not present locally (the test never pulls): %v", image, err)
	}
	dir, err := os.MkdirTemp("/tmp", "bklive")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	root := filepath.Join(dir, "data")
	work := filepath.Join(root, "runs", "r1")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(work, 0o777) // cap-drop ALL: root in the container has no DAC_OVERRIDE
	pol := &sandbox.Policy{Images: []string{image}, Roots: []string{root}, MaxMemoryBytes: 1 << 30, MaxPids: 128, MaxTimeoutSecs: 60}
	if err := pol.Init(); err != nil {
		t.Fatal(err)
	}
	srv := &brokerserver.Server{Policy: pol, Docker: brokerserver.CLI{}, Tokens: brokerserver.ParseTokens([]byte(goodToken))}
	sock := filepath.Join(dir, "b.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: srv.Handler()}
	go hs.Serve(l)
	defer hs.Close()
	c := &brokerclient.Client{Socket: sock, Token: goodToken}
	req := sandbox.Request{Image: image, Argv: []string{"sh", "-c", "echo hello-from-broker; echo err >&2; touch /work/x; exit 7"},
		Memory: "64m", PidsLimit: 32, Network: "none", TimeoutSecs: 30,
		Mounts: []sandbox.Mount{{Host: work, Container: "/work"}}}
	var so, se bytes.Buffer
	code, err := c.Run(context.Background(), req, &so, &se)
	if err != nil || code != 7 || !strings.Contains(so.String(), "hello-from-broker") || !strings.Contains(se.String(), "err") {
		t.Fatalf("code=%d err=%v out=%q err=%q", code, err, so.String(), se.String())
	}
	if _, err := os.Stat(filepath.Join(work, "x")); err != nil {
		t.Fatalf("work mount not writable: %v", err)
	}
	// cancel: the container must be gone afterwards
	ctx, cancel := context.WithCancel(context.Background())
	req.Argv = []string{"sleep", "50"}
	done := make(chan struct{})
	go func() { c.Run(ctx, req, nil, nil); close(done) }()
	time.Sleep(3 * time.Second)
	cancel()
	<-done
	time.Sleep(2 * time.Second)
	out, _ := exec.Command("docker", "ps", "-aq", "--filter", "label=veritysec.broker=1").Output()
	if strings.TrimSpace(string(out)) != "" {
		t.Fatalf("broker container left behind: %s", out)
	}
}
