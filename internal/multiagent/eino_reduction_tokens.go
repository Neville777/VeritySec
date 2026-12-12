package multiagent

import (
	"context"

	"github.com/cloudwego/eino/schema"
)

// reductionTokenCounter is a deterministic, conservative token estimator for the reduction
// middleware. eino's default assumes ~4 chars per token (English prose). Scan output (hex,
// base64, JSON, IPs, ports, paths) tokenizes far worse, so under-counting delays clearing until
// the real context is already over budget. This counter weights each rune by class:
//
//	letters/CJK/other  -> 1/4 token (prose-like; CJK and non-ASCII are counted at 1 token/rune)
//	digits             -> 1/2 token
//	punctuation/symbol -> 1 token
//	whitespace         -> 1/8 token
//
// It never returns less than the default counter would for the same text.
func reductionTokenCounter(_ context.Context, msgs []*schema.Message, tools []*schema.ToolInfo) (int64, error) {
	var quarters int64 // fixed point: 4 per token
	add := func(s string) {
		quarters += estimateQuarterTokens(s)
	}
	for _, m := range msgs {
		if m == nil {
			continue
		}
		add(string(m.Role))
		add(m.ReasoningContent)
		add(m.Content)
		for _, tc := range m.ToolCalls {
			add(tc.Function.Name)
			add(tc.Function.Arguments)
		}
		for _, p := range m.UserInputMultiContent {
			if p.Type == schema.ChatMessagePartTypeText {
				add(p.Text)
			}
		}
		for _, p := range m.AssistantGenMultiContent {
			if p.Type == schema.ChatMessagePartTypeText {
				add(p.Text)
			}
		}
	}
	for _, ti := range tools {
		if ti == nil {
			continue
		}
		add(ti.Name)
		add(ti.Desc)
		if ti.ParamsOneOf != nil {
			if js, err := ti.ParamsOneOf.ToJSONSchema(); err == nil && js != nil {
				if b, err := js.MarshalJSON(); err == nil {
					add(string(b))
				}
			}
		}
	}
	return (quarters + 3) / 4, nil
}

// reductionAgenticTokenCounter is the AgenticMessage variant of reductionTokenCounter.
func reductionAgenticTokenCounter(_ context.Context, msgs []*schema.AgenticMessage, tools []*schema.ToolInfo) (int64, error) {
	var quarters int64
	for _, m := range msgs {
		if m == nil {
			continue
		}
		quarters += estimateQuarterTokens(string(m.Role))
		for _, b := range m.ContentBlocks {
			if b != nil {
				quarters += estimateQuarterTokens(b.String())
			}
		}
	}
	for _, ti := range tools {
		if ti == nil {
			continue
		}
		quarters += estimateQuarterTokens(ti.Name) + estimateQuarterTokens(ti.Desc)
		if ti.ParamsOneOf != nil {
			if js, err := ti.ParamsOneOf.ToJSONSchema(); err == nil && js != nil {
				if b, err := js.MarshalJSON(); err == nil {
					quarters += estimateQuarterTokens(string(b))
				}
			}
		}
	}
	return (quarters + 3) / 4, nil
}

// estimateQuarterTokens returns the estimate in quarter-tokens (4 per token).
func estimateQuarterTokens(s string) int64 {
	var q, ws int64
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			q++
		case r >= '0' && r <= '9':
			q += 2
		case r == ' ' || r == '\n' || r == '\t' || r == '\r':
			ws++
		default: // punctuation, symbols, CJK and other non-ASCII
			q += 4
		}
	}
	q += (ws + 1) / 2 // whitespace: 1/8 token each
	// Never below the default chars/4 estimate (1 quarter-token per byte).
	if floor := int64(len(s)); q < floor {
		q = floor
	}
	return q
}
