package provider

import (
	"testing"

	"github.com/cloudwego/eino/schema"
)

func TestHasSignedStateNilSlice(t *testing.T) {
	a := &AnthropicAdapter{}
	if a.HasSignedState(nil) {
		t.Fatal("nil messages should return false")
	}
}

func TestHasSignedStateNilMessageInSlice(t *testing.T) {
	a := &AnthropicAdapter{}
	msgs := []*schema.AgenticMessage{nil, nil}
	if a.HasSignedState(msgs) {
		t.Fatal("nil messages in slice should return false")
	}
}

func TestHasSignedStateEmptyContentBlocks(t *testing.T) {
	a := &AnthropicAdapter{}
	msgs := []*schema.AgenticMessage{
		{Role: schema.AgenticRoleTypeAssistant, ContentBlocks: []*schema.ContentBlock{}},
	}
	if a.HasSignedState(msgs) {
		t.Fatal("empty content blocks should return false")
	}
}

func TestHasSignedStateSkipsUserMessages(t *testing.T) {
	a := &AnthropicAdapter{}
	msgs := []*schema.AgenticMessage{
		{
			Role: schema.AgenticRoleTypeUser,
			ContentBlocks: []*schema.ContentBlock{
				{Type: schema.ContentBlockTypeReasoning, Reasoning: &schema.Reasoning{Text: "think"}},
			},
		},
	}
	if a.HasSignedState(msgs) {
		t.Fatal("reasoning in user message should not count")
	}
}

func TestHasSignedStateMixedReasoningAndText(t *testing.T) {
	a := &AnthropicAdapter{}
	msgs := []*schema.AgenticMessage{
		{
			Role: schema.AgenticRoleTypeAssistant,
			ContentBlocks: []*schema.ContentBlock{
				schema.NewContentBlock(&schema.AssistantGenText{Text: "hello"}),
				{Type: schema.ContentBlockTypeReasoning, Reasoning: &schema.Reasoning{Text: "think"}},
			},
		},
	}
	if !a.HasSignedState(msgs) {
		t.Fatal("mixed reasoning + text should return true")
	}
}

func TestPrepareAfterReductionNilBlocksInMessages(t *testing.T) {
	a := &AnthropicAdapter{}
	msgs := []*schema.AgenticMessage{
		{
			Role: schema.AgenticRoleTypeAssistant,
			ContentBlocks: []*schema.ContentBlock{
				nil,
				schema.NewContentBlock(&schema.AssistantGenText{Text: "hello"}),
			},
		},
	}
	result := a.PrepareAfterReduction(msgs, 0, 0)
	if len(result) != 1 {
		t.Fatal("should return same slice")
	}
	if len(result[0].ContentBlocks) != 2 {
		t.Fatal("should keep nil blocks and text blocks when no reasoning present")
	}
}

func TestPrepareAfterReductionNoReasoning(t *testing.T) {
	a := &AnthropicAdapter{}
	textBlock := schema.NewContentBlock(&schema.AssistantGenText{Text: "hello"})
	toolBlock := schema.NewContentBlock(&schema.FunctionToolCall{CallID: "tc1", Name: "nmap", Arguments: "{}"})
	msgs := []*schema.AgenticMessage{
		{
			Role:          schema.AgenticRoleTypeAssistant,
			ContentBlocks: []*schema.ContentBlock{textBlock, toolBlock},
		},
	}
	result := a.PrepareAfterReduction(msgs, 0, 0)
	if len(result[0].ContentBlocks) != 2 {
		t.Fatalf("no reasoning = no changes, got %d blocks", len(result[0].ContentBlocks))
	}
}

func TestPrepareAfterReductionStripsReasoningKeepsOthers(t *testing.T) {
	a := &AnthropicAdapter{}
	msgs := []*schema.AgenticMessage{
		{
			Role: schema.AgenticRoleTypeAssistant,
			ContentBlocks: []*schema.ContentBlock{
				{Type: schema.ContentBlockTypeReasoning, Reasoning: &schema.Reasoning{Text: "think", Signature: "sig123"}},
				schema.NewContentBlock(&schema.AssistantGenText{Text: "hello"}),
				schema.NewContentBlock(&schema.FunctionToolCall{CallID: "tc1", Name: "nmap", Arguments: "{}"}),
			},
		},
	}
	result := a.PrepareAfterReduction(msgs, 0, 0)
	blocks := result[0].ContentBlocks
	if len(blocks) != 2 {
		t.Fatalf("expected 2 blocks after stripping reasoning, got %d", len(blocks))
	}
	for _, b := range blocks {
		if b.Type == schema.ContentBlockTypeReasoning {
			t.Fatal("reasoning block should have been stripped")
		}
	}
	if blocks[0].AssistantGenText == nil {
		t.Fatal("first remaining block should be text")
	}
	if blocks[1].FunctionToolCall == nil {
		t.Fatal("second remaining block should be tool call")
	}
}

func TestPrepareAfterReductionSkipsUserMessages(t *testing.T) {
	a := &AnthropicAdapter{}
	msgs := []*schema.AgenticMessage{
		{
			Role: schema.AgenticRoleTypeUser,
			ContentBlocks: []*schema.ContentBlock{
				schema.NewContentBlock(&schema.UserInputText{Text: "query"}),
			},
		},
	}
	result := a.PrepareAfterReduction(msgs, 0, 0)
	if len(result[0].ContentBlocks) != 1 {
		t.Fatal("user messages should be untouched")
	}
}

func TestPrepareAfterReductionNilMessages(t *testing.T) {
	a := &AnthropicAdapter{}
	msgs := []*schema.AgenticMessage{nil, nil}
	result := a.PrepareAfterReduction(msgs, 0, 0)
	if len(result) != 2 {
		t.Fatal("nil messages should pass through")
	}
}
