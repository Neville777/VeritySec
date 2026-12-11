package security

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"veritysec/internal/tooloutput"
)

type recordingSink struct {
	mu       sync.Mutex
	data     strings.Builder
	complete bool
	note     string
	calls    int
}

func (s *recordingSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Write(p)
	return len(p), nil
}

func (s *recordingSink) Finalize(complete bool, note string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.complete = complete
	s.note = note
}

func (s *recordingSink) snapshot() (string, bool, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.String(), s.complete, s.calls
}

func factoryFor(sink tooloutput.DurableSink) DurableSinkFactory {
	return func(ctx context.Context, toolName string) tooloutput.DurableSink { return sink }
}

func TestStreamCommandOutputFinalizesDurableSinkOnExit(t *testing.T) {
	sink := &recordingSink{}
	cmd := exec.Command("/bin/sh", "-c", "printf 'alpha'; printf 'beta'")
	out, err := streamCommandOutput(context.Background(), cmd, nil, 0, 4096, tooloutput.SpillOpts{ToolName: "t"}, factoryFor(sink))
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	if !strings.Contains(out, "alpha") || !strings.Contains(out, "beta") {
		t.Fatalf("output = %q", out)
	}
	data, complete, calls := sink.snapshot()
	if data != "alphabeta" {
		t.Fatalf("durable bytes = %q", data)
	}
	if calls != 1 || !complete {
		t.Fatalf("calls=%d complete=%v", calls, complete)
	}
}

func TestCancelledStreamFinalizesPartialButKeepsReceivedBytes(t *testing.T) {
	sink := &recordingSink{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.Command("/bin/sh", "-c", "printf 'received-before-drop'; sleep 5")
	go func() {
		time.Sleep(250 * time.Millisecond)
		cancel()
	}()
	_, err := streamCommandOutput(ctx, cmd, nil, 0, 4096, tooloutput.SpillOpts{ToolName: "t"}, factoryFor(sink))
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	data, complete, calls := sink.snapshot()
	if data != "received-before-drop" {
		t.Fatalf("durable bytes = %q", data)
	}
	if calls != 1 || complete {
		t.Fatalf("calls=%d complete=%v", calls, complete)
	}
}

func TestExecWithoutDurableFactoryStillRuns(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "printf ok")
	out, err := streamCommandOutput(context.Background(), cmd, nil, 0, 0, tooloutput.SpillOpts{ToolName: "t"}, nil)
	if err != nil || out != "ok" {
		t.Fatalf("out=%q err=%v", out, err)
	}
}
