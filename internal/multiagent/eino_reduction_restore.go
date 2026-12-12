package multiagent

import (
	"strings"

	"github.com/cloudwego/eino/schema"
)

// reductionClearedFlagKey is eino's (unexported) per-message "already processed by reduction"
// marker in Message.Extra. The reduction middleware only looks at it on assistant messages: it
// starts clearing at the first assistant message without it. A guard test pins this string to
// the library's behavior (TestReductionReplayWithoutGuardLifecycle fails if it drifts).
const reductionClearedFlagKey = "_reduction_mw_processed"

// clearPointerMarker identifies the notice eino stores in place of a cleared tool result.
// Both the English and the Chinese (clearWithOffloadingFmtZh) notices are recognised.
var clearPointerMarkers = []string{
	"<persisted-output>Tool result saved to:",
	"<persisted-output>工具结果已保存至:",
}

func isClearedToolPointer(content string) bool {
	c := strings.TrimSpace(content)
	for _, m := range clearPointerMarkers {
		if strings.HasPrefix(c, m) {
			return true
		}
	}
	return false
}

// markRestoredClearedMessages re-applies the in-memory "cleared" flag that is lost when history
// is persisted and rebuilt. Without it, reduction clears pointer messages again and offloads
// the pointer text to the same clear/<tool_call_id> file, overwriting the real tool output.
//
// It flags the leading run of assistant messages whose tool results are all clear pointers (and
// plain assistant text inside that run), stopping at the first tool-calling assistant that still
// holds real output, which mirrors the contiguous prefix the middleware itself produces.
func markRestoredClearedMessages(msgs []*schema.Message) {
	for i := 0; i < len(msgs); i++ {
		m := msgs[i]
		if m == nil || m.Role != schema.Assistant {
			continue
		}
		if len(m.ToolCalls) == 0 {
			setReductionClearedFlag(m)
			continue
		}
		ids := make(map[string]bool, len(m.ToolCalls))
		for _, tc := range m.ToolCalls {
			ids[tc.ID] = false
		}
		for j := i + 1; j < len(msgs); j++ {
			r := msgs[j]
			if r == nil || r.Role != schema.Tool {
				break
			}
			if _, ok := ids[r.ToolCallID]; ok && isClearedToolPointer(r.Content) {
				ids[r.ToolCallID] = true
			}
		}
		for _, cleared := range ids {
			if !cleared {
				return
			}
		}
		setReductionClearedFlag(m)
	}
}

func setReductionClearedFlag(m *schema.Message) {
	if m.Extra == nil {
		m.Extra = make(map[string]any, 1)
	}
	m.Extra[reductionClearedFlagKey] = true
}
