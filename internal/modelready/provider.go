package modelready

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"veritysec/internal/config"
	"veritysec/internal/llm"
	"veritysec/internal/openai"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

func baseURL(cfg config.OpenAIConfig) string {
	b := strings.TrimSuffix(strings.TrimSpace(cfg.BaseURL), "/")
	if b != "" {
		return b
	}
	if llm.IsClaudeProvider(cfg.Provider) {
		return "https://api.anthropic.com"
	}
	return "https://api.openai.com/v1"
}

// NewProviderChecker builds a Checker that talks to real providers (Claude via the
// application's agentic model, everything else via the OpenAI-compatible client).
func NewProviderChecker(logger *zap.Logger) *Checker {
	hc := &http.Client{Timeout: 90 * time.Second}
	return &Checker{
		Logger:   logger,
		Complete: providerCompleter(hc, logger),
		Connect:  func(ctx context.Context, cfg config.OpenAIConfig) CheckResult { return connect(ctx, hc, cfg) },
	}
}

func providerCompleter(hc *http.Client, logger *zap.Logger) Completer {
	return func(ctx context.Context, req Request) (Outcome, error) {
		cfg := req.Cfg
		cfg.BaseURL = baseURL(cfg)
		if llm.IsClaudeProvider(cfg.Provider) {
			m, err := llm.NewClaudeAgenticModel(ctx, cfg, hc, req.MaxTokens, nil)
			if err != nil {
				return Outcome{}, err
			}
			var opts []model.Option
			if req.Workload != nil && len(req.Workload.ToolInfos) > 0 {
				opts = append(opts, model.WithTools(req.Workload.ToolInfos))
			}
			msg, err := m.Generate(ctx, []*schema.AgenticMessage{
				schema.SystemAgenticMessage(req.System),
				schema.UserAgenticMessage(req.User),
			}, opts...)
			if _, refused := llm.AsRefusal(err); refused {
				return Outcome{Refused: true}, nil
			}
			if err != nil {
				return Outcome{}, err
			}
			if llm.IsRefusalMessage(msg) {
				return Outcome{Refused: true}, nil
			}
			text, _ := llm.AgenticText(msg)
			return Outcome{Text: text}, nil
		}
		client := openai.NewClient(&cfg, hc, logger)
		payload := map[string]any{
			"model": cfg.Model,
			"messages": []map[string]string{
				{"role": "system", "content": req.System},
				{"role": "user", "content": req.User},
			},
			"max_completion_tokens": req.MaxTokens,
		}
		if req.Workload != nil && len(req.Workload.OpenAITools) > 0 {
			payload["tools"] = req.Workload.OpenAITools
			payload["tool_choice"] = "none"
		}
		var resp struct {
			Choices []struct {
				FinishReason string `json:"finish_reason"`
				Message      struct {
					Content string `json:"content"`
					Refusal string `json:"refusal"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := client.ChatCompletion(ctx, payload, &resp); err != nil {
			return Outcome{}, err
		}
		if len(resp.Choices) == 0 {
			return Outcome{}, &openai.APIError{StatusCode: http.StatusBadGateway, Body: "response has no choices"}
		}
		ch := resp.Choices[0]
		if ch.FinishReason == "content_filter" || strings.TrimSpace(ch.Message.Refusal) != "" {
			return Outcome{Refused: true}, nil
		}
		return Outcome{Text: ch.Message.Content}, nil
	}
}

// connect checks reachability and authentication via the provider's model-list
// endpoint, which spends no tokens.
func connect(ctx context.Context, hc *http.Client, cfg config.OpenAIConfig) CheckResult {
	start := time.Now()
	res := CheckResult{CheckedAt: start}
	base := baseURL(cfg)
	url := base + "/models"
	claude := llm.IsClaudeProvider(cfg.Provider)
	if claude {
		url = base + "/v1/models"
		if strings.HasSuffix(base, "/v1") {
			url = base + "/models"
		}
	}
	rq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cl := Classify(err)
		res.Status, res.Reason, res.Detail = cl.Status, cl.Reason, cl.Detail
		return res
	}
	for k, v := range cfg.Headers {
		if !strings.Contains(v, "%") {
			rq.Header.Set(k, v)
		}
	}
	key := strings.TrimSpace(cfg.APIKey)
	if claude {
		rq.Header.Set("x-api-key", key)
		rq.Header.Set("anthropic-version", "2023-06-01")
	} else {
		rq.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := hc.Do(rq)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		cl := Classify(err)
		res.Status, res.Reason, res.Detail = cl.Status, cl.Reason, cl.Detail
		return res
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	res.HTTPStatus = resp.StatusCode
	switch {
	case resp.StatusCode/100 == 2:
		res.Status, res.Reason = StatusReady, ReasonOK
	case resp.StatusCode == 404 || resp.StatusCode == 405:
		// Many compatible providers have no model-list endpoint; the endpoint is
		// reachable, and the capability probe still verifies the credential.
		res.Status, res.Reason = StatusReady, ReasonEndpointNoList
		res.Detail = "provider has no model-list endpoint; credentials verified by the capability probe"
	default:
		cl := Classify(&openai.APIError{StatusCode: resp.StatusCode, Body: string(body)})
		res.Status, res.Reason, res.Detail = cl.Status, cl.Reason, cl.Detail
	}
	return res
}
