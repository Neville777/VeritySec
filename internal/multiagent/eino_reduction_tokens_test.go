package multiagent

import (
	"context"
	"strings"
	"testing"

	"github.com/cloudwego/eino/schema"
)

func tokensOf(t *testing.T, content string) int64 {
	t.Helper()
	n, err := reductionTokenCounter(context.Background(), []*schema.Message{{Role: schema.Tool, Content: content}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestReductionTokenCounterIsConservativeAndDeterministic(t *testing.T) {
	prose := strings.Repeat("the quick brown fox ", 500)
	dense := strings.Repeat("10.0.0.1:443 {\"a\":\"0xdeadbeef\"}\n", 500)
	for _, s := range []string{prose, dense} {
		if got, floor := tokensOf(t, s), int64(len(s))/4; got < floor {
			t.Fatalf("counter %d below chars/4 default %d", got, floor)
		}
		if tokensOf(t, s) != tokensOf(t, s) {
			t.Fatal("not deterministic")
		}
	}
	// Dense scan output must be counted well above chars/4 per byte.
	if got := tokensOf(t, dense); got < int64(len(dense))/2 {
		t.Fatalf("dense output undercounted: %d tokens for %d bytes", got, len(dense))
	}
	if tokensOf(t, "") != 1 { // role "tool" only, rounded up
		t.Fatalf("empty content: %d", tokensOf(t, ""))
	}
	cjk := strings.Repeat("扫描结果", 100)
	if got := tokensOf(t, cjk); got < 400 {
		t.Fatalf("CJK undercounted: %d", got)
	}
}

func TestMarkRestoredClearedMessages(t *testing.T) {
	ptr := clearPointer("/x/clear/a")
	msgs := []*schema.Message{
		schema.UserMessage("u"),
		schema.AssistantMessage("text", nil),
		schema.AssistantMessage("", []schema.ToolCall{{ID: "a"}}),
		schema.ToolMessage(ptr, "a"),
		schema.AssistantMessage("", []schema.ToolCall{{ID: "b"}}),
		schema.ToolMessage("real output", "b"),
		schema.AssistantMessage("", []schema.ToolCall{{ID: "c"}}),
		schema.ToolMessage(ptr, "c"),
	}
	markRestoredClearedMessages(msgs)
	want := map[int]bool{1: true, 2: true, 4: false, 6: false}
	for i, w := range want {
		got, _ := msgs[i].Extra[reductionClearedFlagKey].(bool)
		if got != w {
			t.Fatalf("msg %d flagged=%v want %v", i, got, w)
		}
	}
}
