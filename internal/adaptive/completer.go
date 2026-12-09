package adaptive

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"veritysec/internal/config"
	"veritysec/internal/openai"

	"go.uber.org/zap"
)

// ProviderCompleter implements Completer using the platform's existing openai.Client. It is the
// only place that bridges the adaptive layer to a concrete model provider — the adaptive package
// itself imports neither the openai nor the config package directly.
type ProviderCompleter struct {
	client *openai.Client
	model  string
}

// NewProviderCompleter returns a Completer backed by the given OpenAI-compatible config.
// Returns nil (not an error) when the config has no API key or model set, so callers can treat
// a nil Completer as "no model available" without special-casing.
func NewProviderCompleter(cfg *config.OpenAIConfig, logger *zap.Logger) *ProviderCompleter {
	if cfg == nil || strings.TrimSpace(cfg.APIKey) == "" || strings.TrimSpace(cfg.Model) == "" {
		return nil
	}
	return &ProviderCompleter{
		client: openai.NewClient(cfg, nil, logger),
		model:  strings.TrimSpace(cfg.Model),
	}
}

// Complete sends a single system+user turn to the model and returns the assistant text.
func (p *ProviderCompleter) Complete(ctx context.Context, system, user string) (string, error) {
	if p == nil || p.client == nil {
		return "", fmt.Errorf("adaptive: completer is not initialised")
	}
	payload := map[string]interface{}{
		"model": p.model,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"max_tokens": 1024,
	}
	var resp struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := p.client.ChatCompletion(ctx, payload, &resp); err != nil {
		return "", fmt.Errorf("adaptive completer: %w", err)
	}
	if resp.Error != nil && resp.Error.Message != "" {
		return "", fmt.Errorf("adaptive completer: provider error: %s", resp.Error.Message)
	}
	if len(resp.Choices) == 0 || strings.TrimSpace(resp.Choices[0].Message.Content) == "" {
		raw, _ := json.Marshal(resp)
		return "", fmt.Errorf("adaptive completer: empty response from model: %s", raw)
	}
	return resp.Choices[0].Message.Content, nil
}
