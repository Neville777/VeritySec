package multiagent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"veritysec/internal/database"

	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

func TestInvestigationActionGateBlocksUntilCheckUpdate(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "gate.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	inv, err := db.CreateInvestigation(&database.Investigation{ConversationID: "conv-gate", CaseID: "case", Title: "t"}, []database.CheckSpec{{CheckID: "A", Question: "q", Required: true}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES ('e1','nmap','{}','completed',?,?,?)`,
		time.Now().UTC(), "conv-gate", time.Now().UTC().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	mw := investigationActionGateMiddleware(db, "conv-gate", 1)
	count, active, cerr := db.InvestigationActionsSinceCheck("conv-gate")
	t.Logf("count=%d active=%v err=%v invCreated=%v", count, active != nil, cerr, inv.CreatedAt)
	called := 0
	endpoint := func(context.Context, *compose.ToolInput) (*compose.ToolOutput, error) {
		called++
		return &compose.ToolOutput{Result: "executed"}, nil
	}
	wrapped := mw.Invokable(endpoint)
	out, err := wrapped(context.Background(), &compose.ToolInput{Name: "nmap"})
	if err != nil || called != 0 || !strings.Contains(out.Result, "ACTION GATE") {
		t.Fatalf("gate output = %+v called=%d err=%v", out, called, err)
	}
	out, err = wrapped(context.Background(), &compose.ToolInput{Name: "investigation_check"})
	if err != nil || called != 1 || out.Result != "executed" {
		t.Fatalf("check call = %+v called=%d err=%v", out, called, err)
	}
	_ = inv
}

// investigation_status is exempt from the gate just like investigation_check.
func TestInvestigationActionGateExemptsInvestigationStatus(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "gate-status.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.CreateInvestigation(&database.Investigation{ConversationID: "conv-status", CaseID: "case", Title: "t"},
		[]database.CheckSpec{{CheckID: "A", Question: "q", Required: true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES ('e1','nuclei','{}','completed',?,?,?)`,
		time.Now().UTC(), "conv-status", time.Now().UTC().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	mw := investigationActionGateMiddleware(db, "conv-status", 1)
	called := 0
	endpoint := func(context.Context, *compose.ToolInput) (*compose.ToolOutput, error) {
		called++
		return &compose.ToolOutput{Result: "status-result"}, nil
	}
	wrapped := mw.Invokable(endpoint)
	// nmap should be blocked.
	out, err := wrapped(context.Background(), &compose.ToolInput{Name: "nmap"})
	if err != nil || called != 0 || !strings.Contains(out.Result, "ACTION GATE") {
		t.Fatalf("expected gate block, got out=%+v called=%d err=%v", out, called, err)
	}
	// investigation_status must pass through.
	out, err = wrapped(context.Background(), &compose.ToolInput{Name: "investigation_status"})
	if err != nil || called != 1 || out.Result != "status-result" {
		t.Fatalf("investigation_status was blocked: out=%+v called=%d err=%v", out, called, err)
	}
}

// With no active investigation the gate is a no-op: all tools pass through.
func TestInvestigationActionGateIsNoOpWithoutActiveInvestigation(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "gate-noop.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// No investigation created — the gate must not block anything.
	mw := investigationActionGateMiddleware(db, "conv-noop", 1)
	called := 0
	endpoint := func(context.Context, *compose.ToolInput) (*compose.ToolOutput, error) {
		called++
		return &compose.ToolOutput{Result: "executed"}, nil
	}
	wrapped := mw.Invokable(endpoint)
	out, err := wrapped(context.Background(), &compose.ToolInput{Name: "nmap"})
	if err != nil || called != 1 || strings.Contains(out.Result, "ACTION GATE") {
		t.Fatalf("gate blocked a tool with no active investigation: out=%+v called=%d err=%v", out, called, err)
	}
}

// After a checklist update the counter resets: the agent gets a fresh window of actions.
func TestInvestigationActionGateResetsAfterCheckUpdate(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "gate-reset.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	inv, err := db.CreateInvestigation(
		&database.Investigation{ConversationID: "conv-reset", CaseID: "case", Title: "t"},
		[]database.CheckSpec{
			{CheckID: "A", Question: "q-a", Required: true},
			{CheckID: "B", Question: "q-b", Required: true},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	insertExec := func(id string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES (?,?,?,'completed',?,?,?)`,
			id, "nmap", "{}", time.Now().UTC(), "conv-reset", time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond) // ensure created_at ordering
	}
	insertExec("e1")
	insertExec("e1b") // two executions to hit the threshold of 2

	mw := investigationActionGateMiddleware(db, "conv-reset", 2)
	called := 0
	endpoint := func(context.Context, *compose.ToolInput) (*compose.ToolOutput, error) {
		called++
		return &compose.ToolOutput{Result: "executed"}, nil
	}
	wrapped := mw.Invokable(endpoint)

	// First action after threshold — should block.
	out, err := wrapped(context.Background(), &compose.ToolInput{Name: "nmap"})
	if err != nil || called != 0 || !strings.Contains(out.Result, "ACTION GATE") {
		t.Fatalf("expected block before check: out=%+v called=%d err=%v", out, called, err)
	}

	// Record a checklist update and add another execution after it.
	if _, err := db.SetInvestigationCheck(inv.ID, "A", "pass", "evidence-ref", ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond) // ensure e2.created_at > check.updated_at
	insertExec("e2")

	// Gate should allow the tool again — the counter restarted from the check update.
	// e2 is the first action since the check, which is below the threshold of 2.
	out, err = wrapped(context.Background(), &compose.ToolInput{Name: "nmap"})
	if err != nil || called != 1 || strings.Contains(out.Result, "ACTION GATE") {
		t.Fatalf("expected pass after check reset: out=%+v called=%d err=%v", out, called, err)
	}
}

// The streamable path of the middleware must enforce the same gate as the invokable path.
func TestInvestigationActionGateStreamablePathEnforced(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "gate-stream.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.CreateInvestigation(&database.Investigation{ConversationID: "conv-stream", CaseID: "case", Title: "t"},
		[]database.CheckSpec{{CheckID: "A", Question: "q", Required: true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES ('e1','nmap','{}','completed',?,?,?)`,
		time.Now().UTC(), "conv-stream", time.Now().UTC().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	mw := investigationActionGateMiddleware(db, "conv-stream", 1)
	called := 0
	streamEndpoint := func(ctx context.Context, input *compose.ToolInput) (*compose.StreamToolOutput, error) {
		called++
		return &compose.StreamToolOutput{Result: schema.StreamReaderFromArray([]string{"streamed"})}, nil
	}
	wrapped := mw.Streamable(streamEndpoint)

	// Should be blocked on the streamable path too.
	out, err := wrapped(context.Background(), &compose.ToolInput{Name: "nmap"})
	if err != nil {
		t.Fatalf("unexpected error from streamable gate: %v", err)
	}
	var chunks []string
	for {
		chunk, recvErr := out.Result.Recv()
		if recvErr != nil {
			break
		}
		chunks = append(chunks, chunk)
	}
	result := strings.Join(chunks, "")
	if called != 0 || !strings.Contains(result, "ACTION GATE") {
		t.Fatalf("streamable gate did not block: result=%q called=%d", result, called)
	}
}
