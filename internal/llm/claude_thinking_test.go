package llm

import (
	"testing"

	"github.com/cloudwego/eino/schema"
)

func TestFilterInvalidatedThinkingBlocks(t *testing.T) {
	msgs := []*schema.AgenticMessage{
		{
			Role: schema.AgenticRoleTypeUser,
			ContentBlocks: []*schema.ContentBlock{
				schema.NewContentBlock(&schema.UserInputText{Text: "scan 10.0.0.1"}),
			},
		},
		{
			Role: schema.AgenticRoleTypeAssistant,
			ContentBlocks: []*schema.ContentBlock{
				schema.NewContentBlock(&schema.Reasoning{Text: "thinking...", Signature: "sig123"}),
				schema.NewContentBlock(&schema.AssistantGenText{Text: "I'll scan that host."}),
				schema.NewContentBlock(&schema.FunctionToolCall{CallID: "tc1", Name: "nmap", Arguments: `{"target":"10.0.0.1"}`}),
			},
		},
		{
			Role: schema.AgenticRoleTypeUser,
			ContentBlocks: []*schema.ContentBlock{
				schema.NewContentBlock(&schema.FunctionToolResult{
					CallID: "tc1",
					Name:   "nmap",
					Content: []*schema.FunctionToolResultContentBlock{{
						Type: schema.FunctionToolResultContentBlockTypeText,
						Text: &schema.UserInputText{Text: "PORT STATE SERVICE\n22/tcp open ssh"},
					}},
				}),
			},
		},
	}

	result := FilterInvalidatedThinkingBlocks(msgs)

	// User messages should be untouched
	if len(result[0].ContentBlocks) != 1 {
		t.Fatalf("user message blocks: got %d, want 1", len(result[0].ContentBlocks))
	}

	// Assistant message should have reasoning stripped
	assistantBlocks := result[1].ContentBlocks
	if len(assistantBlocks) != 2 {
		t.Fatalf("assistant blocks after filter: got %d, want 2 (text + tool_call)", len(assistantBlocks))
	}
	for _, block := range assistantBlocks {
		if block.Type == schema.ContentBlockTypeReasoning {
			t.Fatal("reasoning block should have been removed")
		}
	}

	// Tool result message should be untouched
	if len(result[2].ContentBlocks) != 1 {
		t.Fatalf("tool result message blocks: got %d, want 1", len(result[2].ContentBlocks))
	}
}

func TestHasReasoningBlocks(t *testing.T) {
	withReasoning := []*schema.AgenticMessage{{
		Role: schema.AgenticRoleTypeAssistant,
		ContentBlocks: []*schema.ContentBlock{
			schema.NewContentBlock(&schema.Reasoning{Text: "thought", Signature: "s"}),
			schema.NewContentBlock(&schema.AssistantGenText{Text: "answer"}),
		},
	}}
	if !HasReasoningBlocks(withReasoning) {
		t.Fatal("expected HasReasoningBlocks=true")
	}

	withoutReasoning := []*schema.AgenticMessage{{
		Role: schema.AgenticRoleTypeAssistant,
		ContentBlocks: []*schema.ContentBlock{
			schema.NewContentBlock(&schema.AssistantGenText{Text: "answer"}),
		},
	}}
	if HasReasoningBlocks(withoutReasoning) {
		t.Fatal("expected HasReasoningBlocks=false")
	}
}

func TestEnsureThinkingBlockBinding(t *testing.T) {
	t.Run("empty fields", func(t *testing.T) {
		fields := make(map[string]any)
		result := ensureThinkingBlockBinding(fields)
		th, ok := result["thinking"].(map[string]any)
		if !ok {
			t.Fatal("thinking field not set")
		}
		if th["type"] != "adaptive" {
			t.Fatalf("thinking.type: got %v, want adaptive", th["type"])
		}
		bb, ok := th["block_binding"].(map[string]any)
		if !ok {
			t.Fatal("block_binding not set")
		}
		if bb["prefix_mismatch_behavior"] != "drop_block" {
			t.Fatalf("prefix_mismatch_behavior: got %v, want drop_block", bb["prefix_mismatch_behavior"])
		}
	})

	t.Run("existing thinking config", func(t *testing.T) {
		fields := map[string]any{
			"thinking": map[string]any{
				"type":          "enabled",
				"budget_tokens": 8192,
			},
		}
		result := ensureThinkingBlockBinding(fields)
		th := result["thinking"].(map[string]any)
		if th["type"] != "enabled" {
			t.Fatalf("should preserve existing type: got %v", th["type"])
		}
		if th["budget_tokens"] != 8192 {
			t.Fatalf("should preserve budget_tokens: got %v", th["budget_tokens"])
		}
		bb := th["block_binding"].(map[string]any)
		if bb["prefix_mismatch_behavior"] != "drop_block" {
			t.Fatalf("should add block_binding")
		}
	})
}
