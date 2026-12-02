package multiagent

import (
	"context"
	"testing"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
)

func TestProviderAwareReductionMiddlewareStripsThinkingBlocks(t *testing.T) {
	mw := newProviderAwareReductionMiddleware("claude")

	msgs := []*schema.AgenticMessage{
		{
			Role: schema.AgenticRoleTypeUser,
			ContentBlocks: []*schema.ContentBlock{
				schema.NewContentBlock(&schema.UserInputText{Text: "scan target"}),
			},
		},
		{
			Role: schema.AgenticRoleTypeAssistant,
			ContentBlocks: []*schema.ContentBlock{
				schema.NewContentBlock(&schema.Reasoning{Text: "thinking...", Signature: "sig1"}),
				schema.NewContentBlock(&schema.AssistantGenText{Text: "Scanning."}),
				schema.NewContentBlock(&schema.FunctionToolCall{CallID: "tc1", Name: "nmap", Arguments: `{}`}),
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
						Text: &schema.UserInputText{Text: "port 22 open"},
					}},
				}),
			},
		},
	}

	state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{Messages: msgs}
	_, state, err := mw.BeforeModelRewriteState(context.Background(), state, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Assistant message should have reasoning stripped
	assistant := state.Messages[1]
	for _, block := range assistant.ContentBlocks {
		if block.Type == schema.ContentBlockTypeReasoning {
			t.Fatal("reasoning block should have been stripped")
		}
	}
	if len(assistant.ContentBlocks) != 2 {
		t.Fatalf("expected 2 blocks (text + tool_call), got %d", len(assistant.ContentBlocks))
	}
}

func TestProviderAwareReductionMiddlewareNoOpForGenericProvider(t *testing.T) {
	mw := newProviderAwareReductionMiddleware("openai")

	msgs := []*schema.AgenticMessage{
		{
			Role: schema.AgenticRoleTypeAssistant,
			ContentBlocks: []*schema.ContentBlock{
				schema.NewContentBlock(&schema.AssistantGenText{Text: "hello"}),
			},
		},
	}

	state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{Messages: msgs}
	_, state, err := mw.BeforeModelRewriteState(context.Background(), state, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Messages[0].ContentBlocks) != 1 {
		t.Fatal("should not modify generic provider messages")
	}
}
