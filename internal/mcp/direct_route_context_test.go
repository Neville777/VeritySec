package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"veritysec/internal/authctx"

	"go.uber.org/zap"
)

func directCallServer(t *testing.T) (*Server, *string) {
	t.Helper()
	s := NewServer(zap.NewNop())
	s.RegisterTool(Tool{Name: "echo", InputSchema: map[string]interface{}{"type": "object"}}, func(ctx context.Context, args map[string]interface{}) (*ToolResult, error) {
		return &ToolResult{Content: []Content{{Type: "text", Text: "ok"}}}, nil
	})
	seen := new(string)
	s.SetToolAuthorizer(func(ctx context.Context, tool string, args map[string]interface{}) error {
		*seen = MCPConversationIDFromContext(ctx)
		if *seen == "" {
			return context.Canceled
		}
		return nil
	})
	return s, seen
}

func postToolCall(t *testing.T, s *Server, headers map[string]string) *Message {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"echo","arguments":{}}}`
	req := httptest.NewRequest(http.MethodPost, "/api/mcp", strings.NewReader(body))
	req = req.WithContext(authctx.WithPrincipal(req.Context(), authctx.NewPrincipal("u1", "user", "all", map[string]bool{"mcp:write": true})))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.HandleHTTP(w, req)
	var msg Message
	if err := json.Unmarshal(w.Body.Bytes(), &msg); err != nil {
		t.Fatalf("decode response: %v body=%s", err, w.Body.String())
	}
	return &msg
}

func TestDirectMCPToolCallFailsClosedWithoutEnvironmentContext(t *testing.T) {
	s, _ := directCallServer(t)
	msg := postToolCall(t, s, nil)
	if msg.Error == nil || !strings.Contains(toString(msg.Error.Data), "X-Conversation-ID") {
		t.Fatalf("response = %+v", msg)
	}
}

func TestDirectMCPToolCallCarriesConversationContextToAuthorizer(t *testing.T) {
	s, seen := directCallServer(t)
	msg := postToolCall(t, s, map[string]string{"X-Conversation-ID": "conv-1"})
	if msg.Type == MessageTypeError {
		t.Fatalf("unexpected error: %+v", msg.Error)
	}
	if *seen != "conv-1" {
		t.Fatalf("authorizer saw conversation %q", *seen)
	}
}

func TestDirectMCPToolCallAcceptsExplicitEnvironmentHeader(t *testing.T) {
	s := NewServer(zap.NewNop())
	s.RegisterTool(Tool{Name: "echo", InputSchema: map[string]interface{}{"type": "object"}}, func(ctx context.Context, args map[string]interface{}) (*ToolResult, error) {
		return &ToolResult{Content: []Content{{Type: "text", Text: "ok"}}}, nil
	})
	var envSeen string
	s.SetToolAuthorizer(func(ctx context.Context, tool string, args map[string]interface{}) error {
		envSeen = MCPEnvironmentIDFromContext(ctx)
		return nil
	})
	msg := postToolCall(t, s, map[string]string{"X-Environment-ID": "env-1"})
	if msg.Type == MessageTypeError {
		t.Fatalf("unexpected error: %+v", msg.Error)
	}
	if envSeen != "env-1" {
		t.Fatalf("authorizer saw environment %q", envSeen)
	}
}

func toString(v interface{}) string {
	s, _ := v.(string)
	return s
}

func TestCompletionHookRunsOnSuccessAndFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		isErr  bool
		status string
	}{
		{name: "success", status: "completed"},
		{name: "failure", isErr: true, status: "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer(zap.NewNop())
			s.RegisterTool(Tool{Name: "echo", InputSchema: map[string]interface{}{"type": "object"}}, func(ctx context.Context, args map[string]interface{}) (*ToolResult, error) {
				if tc.isErr {
					return nil, context.DeadlineExceeded
				}
				return &ToolResult{Content: []Content{{Type: "text", Text: "ok"}}}, nil
			})
			s.SetToolAuthorizer(func(context.Context, string, map[string]interface{}) error { return nil })
			var gotID, gotStatus string
			var calls int
			s.SetToolCompletionHook(func(ctx context.Context, executionID, status string) {
				calls++
				gotID, gotStatus = executionID, status
			})
			msg := postToolCall(t, s, map[string]string{"X-Conversation-ID": "conv-1"})
			if msg.Error != nil && !tc.isErr {
				t.Fatalf("unexpected error: %+v", msg.Error)
			}
			if calls != 1 || gotID == "" || gotStatus != tc.status {
				t.Fatalf("completion hook calls=%d id=%q status=%q", calls, gotID, gotStatus)
			}
		})
	}
}

func TestAuthorizerSeesExecutionIDBeforeDispatch(t *testing.T) {
	s := NewServer(zap.NewNop())
	s.RegisterTool(Tool{Name: "echo", InputSchema: map[string]interface{}{"type": "object"}}, func(ctx context.Context, args map[string]interface{}) (*ToolResult, error) {
		return &ToolResult{Content: []Content{{Type: "text", Text: "ok"}}}, nil
	})
	var seen string
	var hookID string
	s.SetToolAuthorizer(func(ctx context.Context, tool string, args map[string]interface{}) error {
		seen = MCPExecutionIDFromContext(ctx)
		return nil
	})
	s.SetToolCompletionHook(func(ctx context.Context, executionID, status string) { hookID = executionID })
	postToolCall(t, s, map[string]string{"X-Conversation-ID": "conv-1"})
	if seen == "" || seen != hookID {
		t.Fatalf("authorizer execution id=%q hook id=%q", seen, hookID)
	}
}
