package multiagent

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"veritysec/internal/agent"
	"veritysec/internal/llm"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
)

func TestProviderRefusalIsNeverTransient(t *testing.T) {
	ref := &llm.RefusalError{Category: "cyber"}
	if isEinoTransientRunError(ref) || isEinoTransientRunError(fmt.Errorf("wrapped: %w", ref)) {
		t.Fatal("a refusal must never be retried or failed over")
	}
	exhausted := &adk.RetryExhaustedError{LastErr: ref, TotalRetries: 2}
	if isEinoTransientRunError(exhausted) {
		t.Fatal("a refusal behind retry-exhausted must not be transient")
	}
	got, ok := ProviderRefusal(exhausted)
	if !ok || got.Category != "cyber" {
		t.Fatalf("ProviderRefusal through retry-exhausted: %v %v", got, ok)
	}
	if IsProviderRefusal(errors.New("connection reset by peer")) || IsProviderRefusal(nil) {
		t.Fatal("ordinary errors are not refusals")
	}
	// Control: an ordinary network error is still transient.
	if !isEinoTransientRunError(errors.New("read: connection reset by peer")) {
		t.Fatal("transient classification of network errors changed")
	}
}

func TestTagAssistantProducerOnlyLabelsUnlabelledMessages(t *testing.T) {
	prior := schema.AssistantMessage("old", nil)
	prior.Extra = map[string]any{agent.TraceProducerKey: "claude|c|opus"}
	legacy := schema.AssistantMessage("legacy", nil)
	legacy.Extra = map[string]any{agent.TraceProducerKey: agent.ProducerUnknown}
	fresh := schema.AssistantMessage("new", nil)
	user := schema.UserMessage("hi")
	tagAssistantProducer([]*schema.Message{prior, legacy, fresh, user}, "openai|gpt|gpt-5")
	if prior.Extra[agent.TraceProducerKey] != "claude|c|opus" || legacy.Extra[agent.TraceProducerKey] != agent.ProducerUnknown {
		t.Fatal("replayed messages must keep their original producer")
	}
	if fresh.Extra[agent.TraceProducerKey] != "openai|gpt|gpt-5" {
		t.Fatalf("new message extra = %v", fresh.Extra)
	}
	if user.Extra != nil {
		t.Fatal("user messages are not labelled")
	}
	tagAssistantProducer([]*schema.Message{fresh}, "")
}

func TestReplayedHistoryKeepsItsProducerInExtra(t *testing.T) {
	hist := []agent.ChatMessage{
		{Role: "user", Content: "q"},
		{Role: "assistant", Content: "a", Producer: "claude|c|opus"},
	}
	msgs := historyToMessages(hist, nil, nil)
	if len(msgs) != 2 || msgs[1].Extra[agent.TraceProducerKey] != "claude|c|opus" {
		t.Fatalf("msgs = %+v", msgs)
	}
}

func TestRunAttributionBillsFailoverCallToFailoverModelOnly(t *testing.T) {
	var got []ModelCallInfo
	old := ModelCallUsageSink
	ModelCallUsageSink = func(_ string, _ int, _ *schema.TokenUsage, _ string, _ *float64, info ModelCallInfo) {
		got = append(got, info)
	}
	defer func() { ModelCallUsageSink = old }()

	attr := &RunAttribution{MessageID: "msg-1"}
	ctx := WithRunAttribution(context.Background(), attr)
	acc := newEinoRunUsageAccumulator("conv")
	acc.info = ModelCallInfo{Model: "primary-model", Provider: "claude", ChannelID: "primary"}
	acc.attr = runAttributionFrom(ctx)
	usage := &schema.TokenUsage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15}

	acc.AddUsage(usage) // call 1: primary
	runAttributionFrom(ctx).noteFailover(ModelCallInfo{Model: "backup-model", Provider: "openai", ChannelID: "backup"})
	acc.AddUsage(usage) // call 2: failed over
	acc.AddUsage(usage) // call 3: back on the primary

	if len(got) != 3 {
		t.Fatalf("calls = %d", len(got))
	}
	if got[0].Model != "primary-model" || got[1].Model != "backup-model" || got[1].ChannelID != "backup" || got[2].Model != "primary-model" {
		t.Fatalf("attribution = %+v", got)
	}
	for _, g := range got {
		if g.MessageID != "msg-1" {
			t.Fatalf("every call must carry the assistant message id: %+v", g)
		}
	}
	if served, ok := attr.Served(); !ok || served.Model != "primary-model" {
		t.Fatalf("served = %+v", served)
	}
}
