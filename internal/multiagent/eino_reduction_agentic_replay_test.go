package multiagent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	localbk "github.com/cloudwego/eino-ext/adk/backend/local"
	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/adk/middlewares/reduction"
	"github.com/cloudwego/eino/schema"
	"veritysec/internal/config"
)

func newAgenticReplayReduction(t *testing.T, mwCfg config.MultiAgentEinoMiddlewareConfig, guard bool) adk.TypedChatModelAgentMiddleware[*schema.AgenticMessage] {
	t.Helper()
	ctx := context.Background()
	loc, err := localbk.NewBackend(ctx, &localbk.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if guard {
		mw, err := buildAgenticReductionMiddleware(ctx, mwCfg, "", "replay-conv", loc, nil)
		if err != nil {
			t.Fatal(err)
		}
		return mw
	}
	mw, err := reduction.NewTyped[*schema.AgenticMessage](ctx, &reduction.TypedConfig[*schema.AgenticMessage]{
		Backend:           loc,
		RootDir:           reductionCacheRootDir(mwCfg.ReductionRootDir, "", "replay-conv"),
		ReadFileToolName:  "read_file",
		ClearExcludeTools: []string{"task", "exit"},
		MaxLengthForTrunc: mwCfg.ReductionMaxLengthForTruncEffective(),
		MaxTokensForClear: int64(mwCfg.ReductionMaxTokensForClearEffective()),
		TokenCounter:      reductionAgenticTokenCounter,
	})
	if err != nil {
		t.Fatal(err)
	}
	return mw
}

// runAgenticReplayLifecycle mirrors the agentic app path: classic history (historyToMessages) ->
// EinoMessagesToAgentic -> reduction -> AgenticMessagesToEino -> trace persistence -> restore.
func runAgenticReplayLifecycle(t *testing.T, guard, keepFlag bool) (original, clearFile string, final []adk.Message) {
	t.Helper()
	ctx := context.Background()
	mwCfg := config.MultiAgentEinoMiddlewareConfig{
		ReductionRootDir:           t.TempDir(),
		ReductionMaxTokensForClear: 1000,
		ReductionMaxLengthForTrunc: 100000,
	}
	red := newAgenticReplayReduction(t, mwCfg, guard)
	root := reductionCacheRootDir(mwCfg.ReductionRootDir, "", "replay-conv")
	original = nmapLikeOutput("first", 64*1024)
	clearFile = filepath.Join(root, "clear", "call-0")

	msgs := []adk.Message{schema.SystemMessage("sys"), schema.UserMessage("scan the target")}
	msgs = append(msgs, replayToolRound("call-0", original)...)
	msgs = append(msgs, replayToolRound("keep-0", "short")...)

	for cycle := 0; cycle < 4; cycle++ {
		state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{Messages: EinoMessagesToAgentic(msgs)}
		_, st, err := red.BeforeModelRewriteState(ctx, state, nil)
		if err != nil {
			t.Fatalf("cycle %d reduction: %v", cycle, err)
		}
		msgs = AgenticMessagesToEino(st.Messages)
		msgs = persistAndRestore(t, msgs, &mwCfg, keepFlag)
		msgs = append(msgs, replayToolRound(fmt.Sprintf("call-%d", cycle+1), nmapLikeOutput(fmt.Sprintf("round%d", cycle), 64*1024))...)
		msgs = append(msgs, replayToolRound(fmt.Sprintf("keep-%d", cycle+1), "short")...)
	}
	return original, clearFile, msgs
}

func TestAgenticReductionReplayKeepsOriginalOutputWithGuard(t *testing.T) {
	original, clearFile, msgs := runAgenticReplayLifecycle(t, true, true)
	assertOriginalRecoverable(t, original, clearFile, msgs)
}

func TestAgenticReductionReplayRestoredFlagAloneProtectsRawBackend(t *testing.T) {
	original, clearFile, msgs := runAgenticReplayLifecycle(t, false, true)
	assertOriginalRecoverable(t, original, clearFile, msgs)
}

func TestAgenticReductionReplayGuardAloneProtectsEvidence(t *testing.T) {
	original, clearFile, msgs := runAgenticReplayLifecycle(t, true, false)
	assertOriginalRecoverable(t, original, clearFile, msgs)
}

// Without the flag and without the guard the agentic path loses the output too.
func TestAgenticReductionReplayWithoutFixOrGuardLosesOutput(t *testing.T) {
	original, clearFile, _ := runAgenticReplayLifecycle(t, false, false)
	data, err := os.ReadFile(clearFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) == original {
		t.Fatal("agentic loss not reproduced")
	}
	if p, ok := persistedOutputPath(string(data)); !ok || !sameFilePath(p, clearFile) {
		t.Fatalf("expected self-referential pointer, got %.200q", string(data))
	}
}

// The flag key must survive both message conversions (key-drift / conversion guard).
func TestAgenticConversionPreservesClearedFlag(t *testing.T) {
	m := &schema.Message{Role: schema.Assistant, Content: "x", Extra: map[string]any{reductionClearedFlagKey: true}}
	a := EinoMessageToAgentic(m)
	if v, _ := a.Extra[reductionClearedFlagKey].(bool); !v {
		t.Fatal("flag lost classic->agentic")
	}
	back := AgenticMessageToEino(a)
	if len(back) == 0 || back[0].Extra[reductionClearedFlagKey] != true {
		t.Fatal("flag lost agentic->classic")
	}
}

func TestPersistedOutputPathAndClearedPointerBothLanguages(t *testing.T) {
	cases := []struct {
		name, content, path string
		cleared             bool
	}{
		{"en clear", "<persisted-output>Tool result saved to: /r/clear/c1\nUse read_file to view</persisted-output>", "/r/clear/c1", true},
		{"zh clear", "<persisted-output>工具结果已保存至: /r/clear/c1\n使用 read_file 进行查看</persisted-output>", "/r/clear/c1", true},
		{"en trunc", "<persisted-output>\nOutput too large (1MB). Full output saved to: /r/trunc/c2\nPreview", "/r/trunc/c2", false},
		{"zh trunc", "<persisted-output>\n输出结果过大 (1MB). 完整输出保存到: /r/trunc/c2\n预览 (前 10):", "/r/trunc/c2", false},
		{"zh stream notify", "<persisted-output>\n输出结果在流式传输 10 字节后被截断。完整输出保存到: /r/trunc/c3。使用 read_file 进行查看。\n</persisted-output>", "/r/trunc/c3", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := persistedOutputPath(tc.content)
			if !ok || p != tc.path {
				t.Fatalf("path=%q ok=%v want %q", p, ok, tc.path)
			}
			if isClearedToolPointer(tc.content) != tc.cleared {
				t.Fatalf("cleared mismatch")
			}
			if !shouldSkipPointerWrite(tc.path, tc.content) {
				t.Fatal("guard must refuse a self-referential pointer write")
			}
		})
	}
	// Restore flagging for a Chinese cleared pointer.
	msgs := []*schema.Message{
		{Role: schema.Assistant, ToolCalls: []schema.ToolCall{{ID: "c1"}}},
		{Role: schema.Tool, ToolCallID: "c1", Content: cases[1].content},
		{Role: schema.Assistant, ToolCalls: []schema.ToolCall{{ID: "k"}}},
		{Role: schema.Tool, ToolCallID: "k", Content: "short"},
	}
	markRestoredClearedMessages(msgs)
	if msgs[0].Extra[reductionClearedFlagKey] != true || msgs[2].Extra[reductionClearedFlagKey] == true {
		t.Fatalf("flagging wrong: %v %v", msgs[0].Extra, msgs[2].Extra)
	}
}
