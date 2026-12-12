package llm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"

	"veritysec/internal/config"

	agenticclaude "github.com/cloudwego/eino-ext/components/model/agenticclaude"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
)

const anthropicRefusalMessage = "⚠ The AI model's safety filter blocked this request. " +
	"This typically occurs when the conversation includes security/pentesting tool names " +
	"that trigger Anthropic's cyber safety guardrails.\n\n" +
	"To resolve this, apply for Anthropic's Cyber Verification Program:\n" +
	"https://support.claude.com/en/articles/14604842-cyber-verification-program\n\n" +
	"Alternatively, switch to a different AI channel that does not have these restrictions."

func IsClaudeProvider(provider string) bool {
	provider = strings.ToLower(strings.TrimSpace(provider))
	return provider == "claude" || provider == "anthropic"
}

func NewClaudeAgenticModel(
	ctx context.Context,
	cfg config.OpenAIConfig,
	httpClient *http.Client,
	maxTokens int,
	extraFields map[string]any,
) (model.AgenticModel, error) {
	if maxTokens <= 0 {
		maxTokens = cfg.MaxCompletionTokensEffective()
	}
	if cfg.IsDeepSeekEndpointOrModel() {
		httpClient = newDeepSeekAnthropicCompatibleClient(httpClient)
	}
	headers := map[string]string{
		"anthropic-beta": "thinking-binding-controls-2026-08-01",
	}
	if extraFields == nil {
		extraFields = make(map[string]any)
	}
	extraFields = ensureThinkingBlockBinding(extraFields)
	inner, err := agenticclaude.New(ctx, &agenticclaude.Config{
		APIKey:        strings.TrimSpace(cfg.APIKey),
		BaseURL:       strings.TrimSuffix(strings.TrimSpace(cfg.BaseURL), "/"),
		Model:         strings.TrimSpace(cfg.Model),
		MaxTokens:     maxTokens,
		HTTPClient:    httpClient,
		ExtraFields:   extraFields,
		CustomHeaders: headers,
	})
	if err != nil {
		return nil, err
	}
	return &claudeRefusalDetector{inner: inner}, nil
}

func AgenticText(msg *schema.AgenticMessage) (content, reasoning string) {
	if msg == nil {
		return "", ""
	}
	var contentParts, reasoningParts []string
	for _, block := range msg.ContentBlocks {
		if block == nil {
			continue
		}
		switch {
		case block.AssistantGenText != nil:
			contentParts = append(contentParts, block.AssistantGenText.Text)
		case block.Reasoning != nil:
			reasoningParts = append(reasoningParts, block.Reasoning.Text)
		}
	}
	return strings.Join(contentParts, ""), strings.Join(reasoningParts, "")
}

type claudeRefusalDetector struct {
	inner model.AgenticModel
}

// Unwrap returns the wrapped native model so callers (including the agentic model gate)
// can inspect the concrete backend that actually serves requests.
func (m *claudeRefusalDetector) Unwrap() model.AgenticModel {
	if m == nil {
		return nil
	}
	return m.inner
}

func (m *claudeRefusalDetector) Generate(ctx context.Context, input []*schema.AgenticMessage, opts ...model.Option) (*schema.AgenticMessage, error) {
	out, err := m.inner.Generate(ctx, input, opts...)
	if err != nil {
		return nil, err
	}
	// Only the provider's own stop_reason == "refusal" is a refusal. An empty result is NOT converted into one:
	// it stays an empty output so the normal empty-response handling (retry/continue) applies.
	if ref, ok := RefusalFromMessage(out); ok {
		return nil, ref
	}
	return out, nil
}

func (m *claudeRefusalDetector) Stream(ctx context.Context, input []*schema.AgenticMessage, opts ...model.Option) (*schema.StreamReader[*schema.AgenticMessage], error) {
	stream, err := m.inner.Stream(ctx, input, opts...)
	if err != nil {
		return nil, err
	}
	sr, sw := schema.Pipe[*schema.AgenticMessage](1)
	go func() {
		defer sw.Close()
		defer stream.Close()
		for {
			chunk, recvErr := stream.Recv()
			if recvErr != nil {
				if errors.Is(recvErr, io.EOF) {
					return
				}
				// Network errors, timeouts and unexpected EOFs are ordinary errors with their own error kind.
				sw.Send(nil, recvErr)
				return
			}
			if ref, ok := RefusalFromMessage(chunk); ok {
				sw.Send(nil, ref)
				return
			}
			if sw.Send(chunk, nil) {
				return
			}
		}
	}()
	return sr, nil
}

// RefusalError is returned (typed) when the provider ended the turn with stop_reason == "refusal". It is a
// policy decision of the provider, not an outage: it must never be retried, failed over or routed to another
// model automatically. The user decides whether another model should take the turn.
type RefusalError struct {
	Category    string
	Explanation string
}

func (e *RefusalError) Error() string {
	if e == nil {
		return "provider policy refusal"
	}
	msg := "the provider refused this request on policy grounds (stop_reason=refusal)"
	if e.Category != "" {
		msg += " category=" + e.Category
	}
	return msg
}

// AsRefusal reports whether err is (or wraps) a provider policy refusal.
func AsRefusal(err error) (*RefusalError, bool) {
	var ref *RefusalError
	if errors.As(err, &ref) && ref != nil {
		return ref, true
	}
	return nil, false
}

// RefusalFromMessage returns the typed refusal carried by a message whose Anthropic stop_reason is "refusal".
func RefusalFromMessage(msg *schema.AgenticMessage) (*RefusalError, bool) {
	if msg == nil || msg.ResponseMeta == nil || msg.ResponseMeta.ClaudeExtension == nil {
		return nil, false
	}
	ext := msg.ResponseMeta.ClaudeExtension
	if ext.StopReason != "refusal" {
		return nil, false
	}
	ref := &RefusalError{}
	if ext.StopDetails != nil {
		ref.Category = strings.TrimSpace(ext.StopDetails.Category)
		ref.Explanation = strings.TrimSpace(ext.StopDetails.Explanation)
	}
	return ref, true
}

// RefusalUserMessage is the explanatory text shown in the assistant bubble of a refused turn. It is display
// text only and is never part of the model-facing history.
func RefusalUserMessage(ref *RefusalError) string {
	msg := anthropicRefusalMessage
	if ref != nil && ref.Explanation != "" {
		msg += "\n\nProvider explanation: " + ref.Explanation
	}
	return msg
}

// ensureThinkingBlockBinding injects thinking.block_binding into extraFields
// so the Anthropic API gracefully handles invalidated thinking blocks.
func ensureThinkingBlockBinding(fields map[string]any) map[string]any {
	binding := map[string]any{"prefix_mismatch_behavior": "drop_block"}
	if th, ok := fields["thinking"].(map[string]any); ok {
		th["block_binding"] = binding
	} else {
		fields["thinking"] = map[string]any{
			"type":          "adaptive",
			"block_binding": binding,
		}
	}
	return fields
}

// IsRefusalMessage reports whether msg is a raw message whose stop_reason is "refusal".
func IsRefusalMessage(msg *schema.AgenticMessage) bool {
	_, ok := RefusalFromMessage(msg)
	return ok
}

// IsRefusalDisplayText reports whether text is (or starts with) the user-facing refusal notice, including the
// notice stored by older versions as an ordinary assistant answer. Such text is display-only and must never be
// replayed to a model as its own words.
func IsRefusalDisplayText(text string) bool {
	const prefix = "⚠ The AI model's safety filter blocked this request."
	return strings.HasPrefix(strings.TrimSpace(text), prefix)
}
