package multiagent

import (
	"context"
	"testing"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
)

func TestImmutableHistoryMiddlewareSnapshots(t *testing.T) {
	mw := newImmutableHistoryMiddleware()

	toolContent := "PORT STATE SERVICE\n22/tcp open ssh\n80/tcp open http"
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
				schema.NewContentBlock(&schema.AssistantGenText{Text: "Scanning..."}),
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
						Text: &schema.UserInputText{Text: toolContent},
					}},
				}),
			},
		},
	}

	state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{
		Messages: msgs,
	}

	ctx, _, err := mw.BeforeModelRewriteState(context.Background(), state, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate reduction clearing tool content
	toolResultBlock := msgs[2].ContentBlocks[0].FunctionToolResult
	toolResultBlock.Content[0].Text.Text = "[tool output cleared]"

	// The snapshot should still have the original
	snap := ImmutableSnapshotFromContext(ctx)
	if snap == nil {
		t.Fatal("snapshot not in context")
	}
	original := snap.ToolResultByCallID("tc1")
	if original != toolContent {
		t.Fatalf("snapshot tool result = %q, want original content", original)
	}

	// Verify snap.Messages are independent
	snapMsgs := snap.Messages()
	if len(snapMsgs) != 3 {
		t.Fatalf("snapshot messages = %d, want 3", len(snapMsgs))
	}
	snapTool := snapMsgs[2].ContentBlocks[0].FunctionToolResult.Content[0].Text.Text
	if snapTool != toolContent {
		t.Fatalf("snapshot message tool content = %q, want original", snapTool)
	}
}

func TestImmutableSnapshotToolResultByCallIDMissing(t *testing.T) {
	snap := &ImmutableSnapshot{
		messages: []*schema.AgenticMessage{
			{Role: schema.AgenticRoleTypeUser, ContentBlocks: []*schema.ContentBlock{
				schema.NewContentBlock(&schema.UserInputText{Text: "hello"}),
			}},
		},
	}
	if got := snap.ToolResultByCallID("nonexistent"); got != "" {
		t.Fatalf("expected empty for missing callID, got %q", got)
	}
}
