package llm

import "github.com/cloudwego/eino/schema"

// FilterInvalidatedThinkingBlocks removes Reasoning content blocks from
// assistant messages whose signed prefix may no longer match due to context
// reduction.  This is the proactive complement to the API-level drop_block
// recovery: the middleware calls this before the request is serialized so
// that the model receives a clean conversation without stale signatures.
func FilterInvalidatedThinkingBlocks(msgs []*schema.AgenticMessage) []*schema.AgenticMessage {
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
		msg.ContentBlocks = filtered
	}
	return msgs
}

// HasReasoningBlocks reports whether any assistant message in msgs carries
// a Reasoning content block.
func HasReasoningBlocks(msgs []*schema.AgenticMessage) bool {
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
