package llm

import (
	"context"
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
	if agenticOutputIsEmpty(out) {
		return synthesizeRefusalMessage(), nil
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
		hasContent := false
		for {
			chunk, recvErr := stream.Recv()
			if recvErr != nil {
				if !hasContent {
					msg := synthesizeRefusalMessage()
					sw.Send(msg, nil)
				}
				return
			}
			if chunk != nil && !hasContent {
				for _, block := range chunk.ContentBlocks {
					if block != nil {
						hasContent = true
						break
					}
				}
			}
			if sw.Send(chunk, nil) {
				return
			}
		}
	}()
	return sr, nil
}

func synthesizeRefusalMessage() *schema.AgenticMessage {
	return &schema.AgenticMessage{
		Role: schema.AgenticRoleTypeAssistant,
		ContentBlocks: []*schema.ContentBlock{
			schema.NewContentBlock(&schema.AssistantGenText{
				Text: anthropicRefusalMessage,
			}),
		},
	}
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

func agenticOutputIsEmpty(msg *schema.AgenticMessage) bool {
	if msg == nil {
		return true
	}
	for _, block := range msg.ContentBlocks {
		if block != nil {
			return false
		}
	}
	return true
}

// IsRefusalMessage reports whether msg is an Anthropic safety refusal: either the
// synthesized refusal notice produced by the refusal detector, or a raw message whose
// stop_reason is "refusal". Callers use it to tell a policy block from an outage.
func IsRefusalMessage(msg *schema.AgenticMessage) bool {
	if msg == nil {
		return false
	}
	if msg.ResponseMeta != nil && msg.ResponseMeta.ClaudeExtension != nil &&
		msg.ResponseMeta.ClaudeExtension.StopReason == "refusal" {
		return true
	}
	text, _ := AgenticText(msg)
	return text == anthropicRefusalMessage
}
