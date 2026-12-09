package multiagent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"veritysec/internal/database"

	"github.com/cloudwego/eino/compose"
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
