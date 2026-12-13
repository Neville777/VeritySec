package mcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestLookupToolExecutionFallsBackToStorage(t *testing.T) {
	storage := newInMemoryMonitorStorage()
	storage.executions["exec-stored"] = &ToolExecution{
		ID: "exec-stored", ToolName: "nmap", Status: "completed", ConversationID: "c1", StartTime: time.Now(),
	}
	server := &Server{storage: storage, executions: map[string]*ToolExecution{}, logger: zap.NewNop()}

	got := lookupToolExecution(server, nil, "exec-stored")
	if got == nil || got.ID != "exec-stored" {
		t.Fatalf("completed executions must resolve from storage, got %+v", got)
	}
}

func TestExecutionNotFoundMessageOffersRealIDs(t *testing.T) {
	storage := newInMemoryMonitorStorage()
	storage.executions["exec-real"] = &ToolExecution{
		ID: "exec-real", ToolName: "execute-python-script", Status: "completed", ConversationID: "c1", StartTime: time.Now(),
	}
	storage.executions["exec-other"] = &ToolExecution{
		ID: "exec-other", ToolName: "nmap", Status: "completed", ConversationID: "c2", StartTime: time.Now(),
	}
	server := &Server{storage: storage, executions: map[string]*ToolExecution{}, logger: zap.NewNop()}
	ctx := WithMCPConversationID(context.Background(), "c1")

	msg := executionNotFoundMessage(server, ctx, "chatcmpl-tool-9032b20c2f6d1f15")
	for _, want := range []string{"reducer file name", "exec-real (execute-python-script)"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("not-found message missing %q: %s", want, msg)
		}
	}
	if strings.Contains(msg, "exec-other") {
		t.Fatalf("hint leaked another conversation's execution: %s", msg)
	}
}
