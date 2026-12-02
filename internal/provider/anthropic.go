package provider

import "github.com/cloudwego/eino/schema"

// AnthropicAdapter handles Anthropic-specific conversation state,
// particularly signed thinking blocks that are bound to the
// conversation prefix.
type AnthropicAdapter struct{}

func (a *AnthropicAdapter) Name() string { return "claude" }

func (a *AnthropicAdapter) HasSignedState(msgs []*schema.AgenticMessage) bool {
	for _, msg := range msgs {
		if msg == nil || msg.Role != schema.AgenticRoleTypeAssistant {
			continue
		}
		for _, block := range msg.ContentBlocks {
			if block != nil && block.Type == schema.ContentBlockTypeReasoning {
				return true
			}
		}
	}
	return false
}

// PrepareAfterReduction strips reasoning blocks from all historical assistant
// messages.  Thinking block signatures are bound to the exact conversation
// prefix; any modification by the reduction middleware (tool result clearing,
// truncation) invalidates every signature that covered the modified range.
//
// Because the reduction middleware does not expose which indices it changed,
// the safe strategy is to strip all historical thinking blocks.  The model
// will generate fresh thinking for the current turn.
//
// This is the proactive client-side path; the API-level drop_block setting
// is the defensive server-side fallback.
func (a *AnthropicAdapter) PrepareAfterReduction(
	msgs []*schema.AgenticMessage,
	_, _ int,
) []*schema.AgenticMessage {
	for _, msg := range msgs {
		if msg == nil || msg.Role != schema.AgenticRoleTypeAssistant {
			continue
		}
		filtered := make([]*schema.ContentBlock, 0, len(msg.ContentBlocks))
		for _, block := range msg.ContentBlocks {
			if block != nil && block.Type == schema.ContentBlockTypeReasoning {
				continue
			}
			filtered = append(filtered, block)
		}
		if len(filtered) != len(msg.ContentBlocks) {
			msg.ContentBlocks = filtered
		}
	}
	return msgs
}
