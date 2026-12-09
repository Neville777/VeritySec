package adaptive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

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
// It retries on transient provider errors (429 rate-limit, 503 unavailable) with bounded
// exponential backoff so a single slow or throttled call does not propagate as a hard error.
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

	const maxAttempts = 3
	var lastErr error
	backoff := 2 * time.Second
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return "", fmt.Errorf("adaptive completer: context cancelled during retry: %w", ctx.Err())
			case <-time.After(backoff):
			}
			backoff *= 2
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
		err := p.client.ChatCompletion(ctx, payload, &resp)
		if err != nil {
			var apiErr *openai.APIError
			if errors.As(err, &apiErr) && (apiErr.StatusCode == 429 || apiErr.StatusCode == 503) {
				lastErr = fmt.Errorf("adaptive completer (attempt %d): %w", attempt+1, err)
				// Honour Retry-After when the provider supplies it; otherwise keep the
				// exponential backoff already set for this iteration.
				if apiErr.RetryAfter > 0 && apiErr.RetryAfter < 60*time.Second {
					backoff = apiErr.RetryAfter
				}
				continue // retry on rate-limit and service unavailable
			}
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
	return "", fmt.Errorf("adaptive completer: all %d attempts failed: %w", maxAttempts, lastErr)
}
