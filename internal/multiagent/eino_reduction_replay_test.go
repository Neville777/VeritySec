package multiagent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	localbk "github.com/cloudwego/eino-ext/adk/backend/local"
	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/adk/middlewares/reduction"
	"github.com/cloudwego/eino/schema"
	"veritysec/internal/agent"
	"veritysec/internal/config"
)

// nmapLikeOutput builds a large, distinct, nmap-shaped tool output.
func nmapLikeOutput(tag string, minBytes int) string {
	var sb strings.Builder
	sb.WriteString("Starting Nmap 7.94 ( https://nmap.org ) scan " + tag + "\n")
	for i := 0; sb.Len() < minBytes; i++ {
		fmt.Fprintf(&sb, "%d/tcp open service-%d product %s version 1.%d banner=0x%08x\n", 1000+i, i, tag, i%17, i*2654435761)
	}
	sb.WriteString("Nmap done: 1 IP address (1 host up) " + tag + "\n")
	return sb.String()
}

func replayToolRound(callID, output string) []adk.Message {
	return []adk.Message{
		{Role: schema.Assistant, ToolCalls: []schema.ToolCall{{ID: callID, Type: "function", Function: schema.FunctionCall{Name: "execute", Arguments: `{"command":"nmap -sV target"}`}}}},
		{Role: schema.Tool, ToolCallID: callID, ToolName: "execute", Content: output},
	}
}

// persistAndRestore mirrors the app: model-facing trace JSON -> agent.ChatMessage -> historyToMessages.
func persistAndRestore(t *testing.T, msgs []adk.Message, mw *config.MultiAgentEinoMiddlewareConfig, keepFlag bool) []adk.Message {
	t.Helper()
	b, err := json.Marshal(markModelFacingTraceForPersistence(msgs))
	if err != nil {
		t.Fatal(err)
	}
	history, err := agent.ParseTraceMessages(string(b))
	if err != nil {
		t.Fatal(err)
	}
	out := historyToMessages(history, nil, mw)
	if !keepFlag { // simulate the pre-fix behavior: restored messages carry no cleared flag
		for _, m := range out {
			delete(m.Extra, reductionClearedFlagKey)
		}
	}
	return out
}

// newReplayReduction builds the project reduction middleware. With guard=false it uses the same
// configuration but a raw backend, to demonstrate what the guard protects against.
func newReplayReduction(t *testing.T, mwCfg config.MultiAgentEinoMiddlewareConfig, guard bool) adk.ChatModelAgentMiddleware {
	t.Helper()
	ctx := context.Background()
	loc, err := localbk.NewBackend(ctx, &localbk.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if guard {
		mw, err := buildReductionMiddleware(ctx, mwCfg, "", "replay-conv", loc, nil)
		if err != nil {
			t.Fatal(err)
		}
		return mw
	}
	root := reductionCacheRootDir(mwCfg.ReductionRootDir, "", "replay-conv")
	mw, err := reduction.New(ctx, &reduction.Config{
		Backend:           loc,
		RootDir:           root,
		ReadFileToolName:  "read_file",
		ClearExcludeTools: []string{"task", "exit"},
		MaxLengthForTrunc: mwCfg.ReductionMaxLengthForTruncEffective(),
		MaxTokensForClear: int64(mwCfg.ReductionMaxTokensForClearEffective()),
		TokenCounter:      reductionTokenCounter,
	})
	if err != nil {
		t.Fatal(err)
	}
	return mw
}

func runReplayLifecycle(t *testing.T, guard, keepFlag bool) (original, clearFile string, final []adk.Message) {
	t.Helper()
	ctx := context.Background()
	mwCfg := config.MultiAgentEinoMiddlewareConfig{
		ReductionRootDir:           t.TempDir(),
		ReductionMaxTokensForClear: 1000,
		ReductionMaxLengthForTrunc: 100000,
	}
	red := newReplayReduction(t, mwCfg, guard)
	root := reductionCacheRootDir(mwCfg.ReductionRootDir, "", "replay-conv")

	original = nmapLikeOutput("first", 64*1024)
	clearFile = filepath.Join(root, "clear", "call-0")

	msgs := []adk.Message{schema.SystemMessage("sys"), schema.UserMessage("scan the target")}
	msgs = append(msgs, replayToolRound("call-0", original)...)
	msgs = append(msgs, replayToolRound("keep-0", "short")...)

	for cycle := 0; cycle < 4; cycle++ {
		state := &adk.ChatModelAgentState{Messages: msgs}
		_, st, err := red.BeforeModelRewriteState(ctx, state, nil)
		if err != nil {
			t.Fatalf("cycle %d reduction: %v", cycle, err)
		}
		msgs = st.Messages
		// Persist as the app does and restore, then the conversation grows with a new big result.
		msgs = persistAndRestore(t, msgs, &mwCfg, keepFlag)
		msgs = append(msgs, replayToolRound(fmt.Sprintf("call-%d", cycle+1), nmapLikeOutput(fmt.Sprintf("round%d", cycle), 64*1024))...)
		msgs = append(msgs, replayToolRound(fmt.Sprintf("keep-%d", cycle+1), "short")...)
	}
	return original, clearFile, msgs
}

// Full fix (restored messages flagged cleared) with the production guard.
func TestReductionReplayKeepsOriginalOutputWithGuard(t *testing.T) {
	original, clearFile, msgs := runReplayLifecycle(t, true, true)
	assertOriginalRecoverable(t, original, clearFile, msgs)
}

// The source fix alone, with a raw backend: also pins reductionClearedFlagKey to eino's key.
func TestReductionReplayRestoredFlagAloneProtectsRawBackend(t *testing.T) {
	original, clearFile, msgs := runReplayLifecycle(t, false, true)
	assertOriginalRecoverable(t, original, clearFile, msgs)
}

// Guard alone (restored flag stripped, as before the fix) must still protect the evidence.
func TestReductionReplayGuardAloneProtectsEvidence(t *testing.T) {
	original, clearFile, msgs := runReplayLifecycle(t, true, false)
	assertOriginalRecoverable(t, original, clearFile, msgs)
}

// Reproduction of the original bug: no flag on restored messages and no guard. The replayed
// pointer is offloaded over the real output and the evidence is destroyed.
func TestReductionReplayWithoutFixOrGuardLosesOutput(t *testing.T) {
	original, clearFile, _ := runReplayLifecycle(t, false, false)
	data, err := os.ReadFile(clearFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) == original {
		t.Fatal("expected the unguarded, unflagged replay to overwrite the output (hypothesis not reproduced)")
	}
	if p, ok := persistedOutputPath(string(data)); !ok || !sameFilePath(p, clearFile) {
		t.Fatalf("expected a self-referential pointer, got %.200q", string(data))
	}
}

func assertOriginalRecoverable(t *testing.T, original, clearFile string, msgs []adk.Message) {
	t.Helper()
	data, err := os.ReadFile(clearFile)
	if err != nil {
		t.Fatalf("clear file missing: %v", err)
	}
	if string(data) != original {
		t.Fatalf("original output overwritten: %d bytes now: %.200q", len(data), string(data))
	}
	var pointer string
	for _, m := range msgs {
		if m != nil && m.Role == schema.Tool && m.ToolCallID == "call-0" {
			pointer = m.Content
		}
	}
	if !strings.Contains(pointer, "<persisted-output>") {
		t.Fatalf("call-0 should still be a pointer, got %.200q", pointer)
	}
	got, _, resolved := resolvePersistedOutput(pointer, 4, filepath.Dir(filepath.Dir(clearFile)))
	if !resolved || got != original {
		t.Fatalf("pointer does not resolve to original (resolved=%v, %d bytes)", resolved, len(got))
	}
	bounded := boundReadFileToolResult(clearFile, got, 1<<20, filepath.Dir(filepath.Dir(clearFile)))
	if !strings.Contains(bounded, "Starting Nmap 7.94") || !strings.Contains(bounded, "Nmap done: 1 IP address (1 host up) first") {
		t.Fatalf("bounded read lost original text: %.200q", bounded)
	}
}
