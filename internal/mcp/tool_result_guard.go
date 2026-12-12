package mcp

import "veritysec/internal/tooloutput"

const DefaultToolResultMaxBytes = 12000

// ToolResultSpillConfig controls where oversized tool results are written on disk
// before the in-memory/DB/agent-facing payload is truncated.
type ToolResultSpillConfig struct {
	ToolName       string
	RootDir        string
	ProjectID      string
	ConversationID string
	ExecutionID    string
	ParticipantID  string
}

// NormalizeToolResultForStorage returns the canonical result used by both the
// agent-facing response and monitor persistence. When maxBytes is exceeded the
// full text is spilled under the reduction cache tree and replaced with a
// <persisted-output> notice that includes the file path.
func NormalizeToolResultForStorage(result *ToolResult, maxBytes int) *ToolResult {
	return NormalizeToolResultForStorageWithSpill(result, maxBytes, ToolResultSpillConfig{})
}

// NormalizeToolResultForStorageWithSpill is NormalizeToolResultForStorage with
// an explicit spill location (conversation/execution scoped).
func NormalizeToolResultForStorageWithSpill(result *ToolResult, maxBytes int, spill ToolResultSpillConfig) *ToolResult {
	if result == nil {
		return nil
	}
	out := cloneToolResult(result)

	// Scan for prompt injection in every text content block before any further
	// processing. Error results and already-blocked results are exempt — they
	// carry platform-generated text, not external data.
	if !out.IsError && !out.Blocked {
		for i, c := range out.Content {
			if c.Type == "text" {
				out.Content[i].Text = wrapIfInjection(c.Text)
			}
		}
	}

	if maxBytes <= 0 {
		return out
	}

	total := 0
	for _, c := range out.Content {
		if c.Type == "text" {
			total += len(c.Text)
		}
	}
	if total <= maxBytes && total < tooloutput.SummaryMinBytes {
		return out
	}
	full := ToolResultPlainText(out)
	if out.IsError {
		// Error and policy-block results must stay readable (the block marker may live at the
		// tail), so bound them with the generic head/tail notice instead of summarizing.
		if len(full) > maxBytes {
			out.Content = []Content{{Type: "text", Text: tooloutput.BoundWithSpill(full, maxBytes, tooloutput.SpillOpts{
				RootDir:        spill.RootDir,
				ProjectID:      spill.ProjectID,
				ConversationID: spill.ConversationID,
				ExecutionID:    spill.ExecutionID,
				ParticipantID:  spill.ParticipantID,
			})}}
		}
		return out
	}
	bound := tooloutput.SummarizeOrBound(spill.ToolName, full, maxBytes, tooloutput.SpillOpts{
		RootDir:        spill.RootDir,
		ProjectID:      spill.ProjectID,
		ConversationID: spill.ConversationID,
		ExecutionID:    spill.ExecutionID,
		ParticipantID:  spill.ParticipantID,
	})
	out.Content = []Content{{Type: "text", Text: bound}}
	return out
}

func cloneToolResult(in *ToolResult) *ToolResult {
	if in == nil {
		return nil
	}
	out := *in
	if in.Content != nil {
		out.Content = append([]Content(nil), in.Content...)
	}
	return &out
}
