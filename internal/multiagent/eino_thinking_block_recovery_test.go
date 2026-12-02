package multiagent

import (
	"fmt"
	"testing"

	"github.com/cloudwego/eino/schema"
)

func TestIsThinkingBlockSignatureError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unrelated", fmt.Errorf("connection reset"), false},
		{"signature error", fmt.Errorf("Invalid signature in thinking block. The block is bound to a different conversation."), true},
		{"api error wrapper", fmt.Errorf("anthropic: invalid_request_error: Invalid thinking block signature"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isThinkingBlockSignatureError(tt.err); got != tt.want {
				t.Fatalf("isThinkingBlockSignatureError() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAttemptThinkingBlockRecovery(t *testing.T) {
	t.Run("non-thinking error returns unhandled", func(t *testing.T) {
		result := attemptThinkingBlockRecovery(
			fmt.Errorf("connection reset"),
			nil, nil, nil, 0, "claude", nil,
		)
		if result.Handled {
			t.Fatal("should not handle non-thinking errors")
		}
	})

	t.Run("thinking error strips reasoning blocks", func(t *testing.T) {
		msgs := []*schema.Message{
			schema.UserMessage("scan 10.0.0.1"),
			{
				Role:             schema.Assistant,
				Content:          "I'll scan that.",
				ReasoningContent: "thinking about it",
				ToolCalls: []schema.ToolCall{{
					ID:       "tc1",
					Type:     "function",
					Function: schema.FunctionCall{Name: "nmap", Arguments: `{"target":"10.0.0.1"}`},
				}},
			},
			{
				Role:       schema.Tool,
				Content:    "PORT STATE SERVICE\n22/tcp open ssh",
				ToolCallID: "tc1",
				ToolName:   "nmap",
			},
		}

		result := attemptThinkingBlockRecovery(
			fmt.Errorf("Invalid signature in thinking block"),
			nil, nil, msgs, 0, "claude", nil,
		)
		if !result.Handled {
			t.Fatal("should handle thinking block errors")
		}
		if len(result.RestartMsgs) == 0 {
			t.Fatal("should return restart messages")
		}
		for _, msg := range result.RestartMsgs {
			if msg.ReasoningContent != "" {
				t.Fatalf("reasoning should be stripped; got %q", msg.ReasoningContent)
			}
		}
		// Tool results should be preserved
		var hasToolResult bool
		for _, msg := range result.RestartMsgs {
			if msg.Role == schema.Tool && msg.Content != "" {
				hasToolResult = true
			}
		}
		if !hasToolResult {
			t.Fatal("tool results should be preserved in restart messages")
		}
	})
}
