package multiagent

import (
	"context"
	"sync"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
)

type immutableHistoryContextKey struct{}

// ImmutableSnapshot holds the original conversation messages before reduction
// modifies them. Code that needs the unmodified tool results (e.g. resumable
// orchestration, attack-chain replay) retrieves this via
// ImmutableSnapshotFromContext.
type ImmutableSnapshot struct {
	mu       sync.Mutex
	messages []*schema.AgenticMessage
}

func (s *ImmutableSnapshot) Messages() []*schema.AgenticMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*schema.AgenticMessage, len(s.messages))
	copy(out, s.messages)
	return out
}

// ToolResultByCallID looks up the original, untruncated tool result for a
// given tool call ID from the immutable snapshot.
func (s *ImmutableSnapshot) ToolResultByCallID(callID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, msg := range s.messages {
		if msg == nil {
			continue
		}
		for _, block := range msg.ContentBlocks {
			if block == nil || block.FunctionToolResult == nil {
				continue
			}
			if block.FunctionToolResult.CallID == callID {
				return functionToolResultText(block.FunctionToolResult)
			}
		}
	}
	return ""
}

func functionToolResultText(r *schema.FunctionToolResult) string {
	if r == nil {
		return ""
	}
	var text string
	for _, c := range r.Content {
		if c != nil && c.Text != nil {
			text += c.Text.Text
		}
	}
	return text
}

// ImmutableSnapshotFromContext retrieves the snapshot stored by the
// immutableHistoryMiddleware.
func ImmutableSnapshotFromContext(ctx context.Context) *ImmutableSnapshot {
	v, _ := ctx.Value(immutableHistoryContextKey{}).(*ImmutableSnapshot)
	return v
}

// immutableHistoryMiddleware snapshots the conversation messages before
// reduction or summarization can modify them in-place.  It runs first in the
// BeforeModelRewriteState chain.
//
// The snapshot is stored in the context so downstream code (the run loop,
// finalization, attack-chain recovery) can access the original tool results
// even after reduction has cleared or truncated them.
type immutableHistoryMiddleware struct {
	*adk.TypedBaseChatModelAgentMiddleware[*schema.AgenticMessage]
	snapshot *ImmutableSnapshot
}

func newImmutableHistoryMiddleware() *immutableHistoryMiddleware {
	return &immutableHistoryMiddleware{
		snapshot: &ImmutableSnapshot{},
	}
}

func (m *immutableHistoryMiddleware) Snapshot() *ImmutableSnapshot {
	return m.snapshot
}

func (m *immutableHistoryMiddleware) BeforeModelRewriteState(
	ctx context.Context,
	state *adk.TypedChatModelAgentState[*schema.AgenticMessage],
	mc *adk.TypedModelContext[*schema.AgenticMessage],
) (context.Context, *adk.TypedChatModelAgentState[*schema.AgenticMessage], error) {
	snapshot := deepCopyAgenticMessages(state.Messages)
	m.snapshot.mu.Lock()
	m.snapshot.messages = snapshot
	m.snapshot.mu.Unlock()
	ctx = context.WithValue(ctx, immutableHistoryContextKey{}, m.snapshot)
	return ctx, state, nil
}

func deepCopyAgenticMessages(msgs []*schema.AgenticMessage) []*schema.AgenticMessage {
	if len(msgs) == 0 {
		return nil
	}
	out := make([]*schema.AgenticMessage, len(msgs))
	for i, msg := range msgs {
		if msg == nil {
			continue
		}
		cp := &schema.AgenticMessage{
			Role:         msg.Role,
			Extra:        cloneAnyMap(msg.Extra),
			ResponseMeta: msg.ResponseMeta,
		}
		if len(msg.ContentBlocks) > 0 {
			cp.ContentBlocks = make([]*schema.ContentBlock, len(msg.ContentBlocks))
			for j, block := range msg.ContentBlocks {
				if block == nil {
					continue
				}
				cp.ContentBlocks[j] = deepCopyContentBlock(block)
			}
		}
		out[i] = cp
	}
	return out
}

func deepCopyContentBlock(block *schema.ContentBlock) *schema.ContentBlock {
	cp := &schema.ContentBlock{Type: block.Type}
	switch {
	case block.Reasoning != nil:
		cp.Reasoning = &schema.Reasoning{
			Text:      block.Reasoning.Text,
			Signature: block.Reasoning.Signature,
		}
	case block.AssistantGenText != nil:
		cp.AssistantGenText = &schema.AssistantGenText{Text: block.AssistantGenText.Text}
	case block.UserInputText != nil:
		cp.UserInputText = &schema.UserInputText{Text: block.UserInputText.Text}
	case block.FunctionToolCall != nil:
		cp.FunctionToolCall = &schema.FunctionToolCall{
			CallID:    block.FunctionToolCall.CallID,
			Name:      block.FunctionToolCall.Name,
			Arguments: block.FunctionToolCall.Arguments,
		}
	case block.FunctionToolResult != nil:
		orig := block.FunctionToolResult
		result := &schema.FunctionToolResult{
			CallID: orig.CallID,
			Name:   orig.Name,
		}
		if len(orig.Content) > 0 {
			result.Content = make([]*schema.FunctionToolResultContentBlock, len(orig.Content))
			for k, c := range orig.Content {
				if c == nil {
					continue
				}
				cpC := &schema.FunctionToolResultContentBlock{Type: c.Type}
				if c.Text != nil {
					cpC.Text = &schema.UserInputText{Text: c.Text.Text}
				}
				result.Content[k] = cpC
			}
		}
		cp.FunctionToolResult = result
	default:
		return block
	}
	return cp
}
