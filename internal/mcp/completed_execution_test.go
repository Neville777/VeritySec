package mcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestWithCompletedExecutions_NilCtxReturnsNil(t *testing.T) {
	//nolint: staticcheck // deliberately testing nil
	ctx := WithCompletedExecutions(nil, []CompletedExecution{{ExecutionID: "e1", ToolName: "nmap_scan"}})
	if ctx != nil {
		t.Fatal("expected nil context")
	}
}

func TestWithCompletedExecutions_EmptySliceNoOp(t *testing.T) {
	bg := context.Background()
	ctx := WithCompletedExecutions(bg, nil)
	if ctx != bg {
		t.Fatal("expected identical context when no completions")
	}
}

func TestIsCompletedToolName_HitAndMiss(t *testing.T) {
	ctx := WithCompletedExecutions(context.Background(), []CompletedExecution{
		{ExecutionID: "exec-1", ToolName: "nmap_scan"},
		{ExecutionID: "exec-2", ToolName: "nuclei_scan"},
	})

	eid, blocked := IsCompletedToolName(ctx, "nmap_scan")
	if !blocked || eid != "exec-1" {
		t.Fatalf("expected blocked=true eid=exec-1, got blocked=%v eid=%s", blocked, eid)
	}

	eid, blocked = IsCompletedToolName(ctx, "nuclei_scan")
	if !blocked || eid != "exec-2" {
		t.Fatalf("expected blocked=true eid=exec-2, got blocked=%v eid=%s", blocked, eid)
	}

	eid, blocked = IsCompletedToolName(ctx, "gobuster_scan")
	if blocked {
		t.Fatal("expected not blocked for unregistered tool")
	}
	if eid != "" {
		t.Fatalf("expected empty eid, got %s", eid)
	}
}

func TestIsCompletedToolName_NilContext(t *testing.T) {
	//nolint: staticcheck
	_, blocked := IsCompletedToolName(nil, "nmap_scan")
	if blocked {
		t.Fatal("nil context must not block")
	}
}

func TestCallTool_BlocksCompletedTool(t *testing.T) {
	server := NewServer(nil)
	server.RegisterTool(Tool{Name: "nmap_scan", Description: "test"}, func(ctx context.Context, args map[string]interface{}) (*ToolResult, error) {
		return &ToolResult{Content: []Content{{Type: "text", Text: "scan output"}}}, nil
	})

	ctx := WithCompletedExecutions(context.Background(), []CompletedExecution{
		{ExecutionID: "prev-exec-1", ToolName: "nmap_scan"},
	})

	result, _, err := server.CallTool(ctx, "nmap_scan", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if !result.IsError {
		t.Fatal("expected IsError=true for blocked tool")
	}
	text := ToolResultPlainText(result)
	if !strings.Contains(text, "BLOCKED") || !strings.Contains(text, "prev-exec-1") {
		t.Fatalf("expected BLOCKED message mentioning execution ID, got: %s", text)
	}
}

func TestCallTool_AllowsNonCompletedTool(t *testing.T) {
	server := NewServer(nil)
	server.RegisterTool(Tool{Name: "gobuster_scan", Description: "test"}, func(ctx context.Context, args map[string]interface{}) (*ToolResult, error) {
		return &ToolResult{Content: []Content{{Type: "text", Text: "gobuster output"}}}, nil
	})

	ctx := WithCompletedExecutions(context.Background(), []CompletedExecution{
		{ExecutionID: "prev-exec-1", ToolName: "nmap_scan"},
	})

	result, _, err := server.CallTool(ctx, "gobuster_scan", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	text := ToolResultPlainText(result)
	if strings.Contains(text, "BLOCKED") {
		t.Fatalf("non-completed tool should not be blocked, got: %s", text)
	}
	if text != "gobuster output" {
		t.Fatalf("expected normal output, got: %s", text)
	}
}

func TestCallTool_NoCompletedContext_ToolRuns(t *testing.T) {
	server := NewServer(nil)
	called := make(chan struct{}, 1)
	server.RegisterTool(Tool{Name: "nmap_scan", Description: "test"}, func(ctx context.Context, args map[string]interface{}) (*ToolResult, error) {
		called <- struct{}{}
		return &ToolResult{Content: []Content{{Type: "text", Text: "scan done"}}}, nil
	})

	result, _, err := server.CallTool(context.Background(), "nmap_scan", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("handler was not called")
	}
	if result.IsError {
		t.Fatalf("expected no error, got: %s", ToolResultPlainText(result))
	}
}
