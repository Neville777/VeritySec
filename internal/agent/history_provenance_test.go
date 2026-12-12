package agent

import (
	"strings"
	"testing"
)

func claudeOpus() Producer { return Producer{Provider: "claude", ChannelID: "claude", Model: "opus"} }
func gpt() Producer        { return Producer{Provider: "openai", ChannelID: "gpt", Model: "gpt-5"} }

func sampleHistory(p Producer) []ChatMessage {
	return []ChatMessage{
		{Role: "user", Content: "scan it"},
		{Role: "assistant", Content: "running nmap", ReasoningContent: "thinking...", ReasoningSignature: "sig-abc", Producer: p.String(),
			ToolCalls: []ToolCall{{ID: "toolu_01/bad id+", Type: "function", Function: FunctionCall{Name: "nmap"}}}},
		{Role: "tool", ToolCallID: "toolu_01/bad id+", Content: "open: 22"},
	}
}

func TestForeignProducerLosesReasoningButKeepsTextAndToolCalls(t *testing.T) {
	out, rep := PrepareHistoryForProducer(sampleHistory(claudeOpus()), gpt(), false)
	a := out[1]
	if a.ReasoningContent != "" || a.ReasoningSignature != "" {
		t.Fatalf("reasoning must be stripped: %+v", a)
	}
	if a.Content != "running nmap" || len(a.ToolCalls) != 1 || a.ToolCalls[0].Function.Name != "nmap" {
		t.Fatalf("text and tool calls must survive: %+v", a)
	}
	if rep.ReasoningStripped != 1 {
		t.Fatalf("report = %+v", rep)
	}
}

func TestSameModelKeepsReasoningAndSignature(t *testing.T) {
	out, rep := PrepareHistoryForProducer(sampleHistory(claudeOpus()), Producer{Provider: "anthropic", ChannelID: "other-channel", Model: "OPUS"}, false)
	if out[1].ReasoningContent == "" || out[1].ReasoningSignature != "sig-abc" || rep.ReasoningStripped != 0 {
		t.Fatalf("same provider+model must keep reasoning: %+v %+v", out[1], rep)
	}
}

func TestDifferentModelOfSameProviderIsForeign(t *testing.T) {
	out, _ := PrepareHistoryForProducer(sampleHistory(claudeOpus()), Producer{Provider: "claude", Model: "sonnet"}, false)
	if out[1].ReasoningSignature != "" {
		t.Fatal("a signature written by another model must not be replayed")
	}
}

func TestUnknownProducerKeptUnlessModelChanged(t *testing.T) {
	h := sampleHistory(Producer{})
	out, _ := PrepareHistoryForProducer(h, gpt(), false)
	if out[1].ReasoningSignature == "" || out[1].Producer != ProducerUnknown {
		t.Fatalf("legacy messages are kept (and marked unknown) when no model change was detected: %+v", out[1])
	}
	out, _ = PrepareHistoryForProducer(h, gpt(), true)
	if out[1].ReasoningSignature != "" {
		t.Fatal("legacy messages are foreign once a model change was detected")
	}
	if h[1].ReasoningSignature == "" {
		t.Fatal("the input history must not be mutated")
	}
}

func TestToolCallIDsNormalisedConsistentlyOnCallAndResult(t *testing.T) {
	out, rep := PrepareHistoryForProducer(sampleHistory(claudeOpus()), gpt(), false)
	callID, resultID := out[1].ToolCalls[0].ID, out[2].ToolCallID
	if callID != resultID || !validToolCallID.MatchString(callID) || strings.Contains(callID, "/") {
		t.Fatalf("call %q result %q", callID, resultID)
	}
	if rep.ToolIDsRewritten != 1 {
		t.Fatalf("report = %+v", rep)
	}
	again, _ := PrepareHistoryForProducer(sampleHistory(claudeOpus()), gpt(), false)
	if again[1].ToolCalls[0].ID != callID {
		t.Fatal("normalisation must be deterministic")
	}
}

func TestValidToolCallIDsAreUntouched(t *testing.T) {
	h := []ChatMessage{
		{Role: "assistant", ToolCalls: []ToolCall{{ID: "toolu_01AbC-9_x"}, {ID: "call_abc123"}}},
		{Role: "tool", ToolCallID: "toolu_01AbC-9_x"},
	}
	out, n := NormalizeToolCallIDs(h)
	if n != 0 || out[0].ToolCalls[0].ID != "toolu_01AbC-9_x" || out[1].ToolCallID != "toolu_01AbC-9_x" {
		t.Fatalf("%+v n=%d", out, n)
	}
	long := strings.Repeat("a", 41)
	out, n = NormalizeToolCallIDs([]ChatMessage{{Role: "assistant", ToolCalls: []ToolCall{{ID: long}}}, {Role: "tool", ToolCallID: long}})
	if n != 1 || len(out[0].ToolCalls[0].ID) > 40 || out[0].ToolCalls[0].ID != out[1].ToolCallID {
		t.Fatalf("over-long id not shortened consistently: %+v", out)
	}
}

func TestProducerRoundTripThroughTraceJSON(t *testing.T) {
	msgs := []ChatMessage{{Role: "user", Content: "hi"}, {Role: "assistant", Content: "yo", Producer: claudeOpus().String()}}
	js, err := MessagesToTraceJSON(msgs)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseTraceMessages(js)
	if err != nil || len(back) != 2 || back[1].Producer != claudeOpus().String() {
		t.Fatalf("%v %+v", err, back)
	}
	if got := ParseProducer(back[1].Producer); got != claudeOpus() {
		t.Fatalf("%+v", got)
	}
}
