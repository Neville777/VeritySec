package multiagent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"veritysec/internal/einomcp"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
)

func evidenceToolCallMessage(callID, name, args string) *schema.AgenticMessage {
	return &schema.AgenticMessage{
		Role: schema.AgenticRoleTypeAssistant,
		ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.FunctionToolCall{
			CallID:    callID,
			Name:      name,
			Arguments: args,
		})},
	}
}

func evidenceToolResultMessage(callID, name, text string) *schema.AgenticMessage {
	return &schema.AgenticMessage{
		Role: schema.AgenticRoleTypeUser,
		ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.FunctionToolResult{
			CallID: callID,
			Name:   name,
			Content: []*schema.FunctionToolResultContentBlock{{
				Type: schema.FunctionToolResultContentBlockTypeText,
				Text: &schema.UserInputText{Text: text},
			}},
		})},
	}
}

func messagesContainText(messages []*schema.AgenticMessage, substr string) bool {
	for _, msg := range messages {
		if msg == nil {
			continue
		}
		for _, block := range msg.ContentBlocks {
			if block != nil && block.UserInputText != nil && strings.Contains(block.UserInputText.Text, substr) {
				return true
			}
		}
	}
	return false
}

func TestRunEvidenceTrackerRequiresNovelSuccessfulOutput(t *testing.T) {
	tracker := newRunEvidenceTracker()
	baseline := []*schema.AgenticMessage{
		evidenceToolCallMessage("old", "web_fetch", `{"url":"https://example.com"}`),
		evidenceToolResultMessage("old", "web_fetch", "historical page content that is long enough"),
	}
	if snap := tracker.Observe(baseline); snap.TotalEvidence != 0 {
		t.Fatalf("baseline total evidence = %d, want 0", snap.TotalEvidence)
	}

	messages := append([]*schema.AgenticMessage(nil), baseline...)
	messages = append(messages,
		evidenceToolCallMessage("c1", "web_fetch", `{"url":"https://a.example"}`),
		evidenceToolResultMessage("c1", "web_fetch", "unique output from target a that exceeds threshold"),
	)
	if snap := tracker.Observe(messages); snap.TotalEvidence != 1 || snap.NewEvidenceSinceLast != 1 {
		t.Fatalf("after first result: total=%d delta=%d, want 1/1", snap.TotalEvidence, snap.NewEvidenceSinceLast)
	}

	messages = append(messages,
		evidenceToolCallMessage("c2", "web_fetch", `{"url":"https://a.example"}`),
		evidenceToolResultMessage("c2", "web_fetch", "unique output from target a that exceeds threshold"),
	)
	if snap := tracker.Observe(messages); snap.TotalEvidence != 1 || snap.NewEvidenceSinceLast != 0 {
		t.Fatalf("after duplicate output: total=%d delta=%d, want 1/0", snap.TotalEvidence, snap.NewEvidenceSinceLast)
	}

	messages = append(messages,
		evidenceToolCallMessage("c3", "web_fetch", `{"url":"https://b.example"}`),
		evidenceToolResultMessage("c3", "web_fetch", einomcp.ToolErrorPrefix+"connection failed"),
	)
	if snap := tracker.Observe(messages); snap.TotalEvidence != 1 || snap.NewEvidenceSinceLast != 0 {
		t.Fatalf("after failed result: total=%d delta=%d, want 1/0", snap.TotalEvidence, snap.NewEvidenceSinceLast)
	}
}

func TestTokenGuardPausesWhenNoNewEvidenceAbovePauseBudget(t *testing.T) {
	guard := &runTokenGuard{budget: 100000, warnBudget: 30000, pauseBudget: 60000}
	acc := newEinoRunUsageAccumulator("conv")
	acc.AddUsage(&schema.TokenUsage{TotalTokens: 61000})
	guard.Bind(acc)

	if err := guard.CheckWithProgressDelta(1); err != nil {
		t.Fatalf("initial progress check failed: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := guard.CheckWithProgressDelta(0); err != nil {
			t.Fatalf("stagnant check %d failed early: %v", i+1, err)
		}
	}
	if err := guard.CheckWithProgressDelta(0); !errors.Is(err, errRunTokenBudgetPaused) {
		t.Fatalf("err = %v, want errRunTokenBudgetPaused", err)
	}
}

func TestTokenGuardWrapUpTriggersNearHardBudget(t *testing.T) {
	guard := &runTokenGuard{budget: 300000, warnBudget: 180000, pauseBudget: 240000}
	acc := newEinoRunUsageAccumulator("conv")
	acc.AddUsage(&schema.TokenUsage{TotalTokens: 270000})
	guard.Bind(acc)
	if !guard.shouldInjectWrapUp() {
		t.Fatal("wrap-up should trigger at 90% of the hard budget")
	}
	if guard.shouldInjectWrapUp() {
		t.Fatal("wrap-up should inject only once")
	}

	early := &runTokenGuard{budget: 300000, warnBudget: 180000, pauseBudget: 240000}
	earlyAcc := newEinoRunUsageAccumulator("conv-early")
	earlyAcc.AddUsage(&schema.TokenUsage{TotalTokens: 269999})
	early.Bind(earlyAcc)
	if early.shouldInjectWrapUp() {
		t.Fatal("wrap-up fired below 90% of the hard budget")
	}
}

func TestTokenGuardIterationWrapUpFiresBeforeCeiling(t *testing.T) {
	guard := &runTokenGuard{budget: 100000}
	guard.SetMaxIterations(10)
	if guard.shouldInjectIterationWrapUp(6) {
		t.Fatal("iteration wrap-up fired too early")
	}
	if !guard.shouldInjectIterationWrapUp(7) {
		t.Fatal("iteration wrap-up should fire at the reserved margin")
	}
	if guard.shouldInjectIterationWrapUp(8) {
		t.Fatal("iteration wrap-up should inject only once")
	}
}

func TestTokenGuardMiddlewareInjectsReplanAfterFailedActions(t *testing.T) {
	guard := &runTokenGuard{budget: 100000}
	acc := newEinoRunUsageAccumulator("conv")
	acc.AddUsage(&schema.TokenUsage{TotalTokens: 1})
	guard.Bind(acc)
	mw := guard.Middleware().(*runTokenGuardMiddleware)
	state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{}

	if _, _, err := mw.BeforeModelRewriteState(context.Background(), state, nil); err != nil {
		t.Fatalf("baseline call: %v", err)
	}
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("f%d", i)
		state.Messages = append(state.Messages,
			evidenceToolCallMessage(id, "tool-"+id, "{}"),
			evidenceToolResultMessage(id, "tool-"+id, einomcp.ToolErrorPrefix+"failed"),
		)
	}
	if _, _, err := mw.BeforeModelRewriteState(context.Background(), state, nil); err != nil {
		t.Fatalf("replan call: %v", err)
	}
	if !messagesContainText(state.Messages, "NO NEW EVIDENCE") {
		t.Fatal("expected no-evidence replan instruction to be injected")
	}
	before := len(state.Messages)
	if _, _, err := mw.BeforeModelRewriteState(context.Background(), state, nil); err != nil {
		t.Fatalf("repeat replan call: %v", err)
	}
	if len(state.Messages) != before {
		t.Fatalf("replan instruction injected repeatedly: %d -> %d messages", before, len(state.Messages))
	}
}

type iterationLimitSuccessTool struct{}

func (iterationLimitSuccessTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{
		Name:        "probe",
		Desc:        "Always succeeds",
		ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{}),
	}, nil
}

func (iterationLimitSuccessTool) InvokableRun(context.Context, string, ...tool.Option) (string, error) {
	return "unique tool output from the probe that exceeds the progress threshold", nil
}

func TestRunLoopConvertsIterationLimitToPartialResult(t *testing.T) {
	model := &scriptedModel{reply: func(call int) *schema.AgenticMessage {
		return toolCallReply(fmt.Sprintf("call-%d", call), "probe", "{}")
	}}
	agent, err := newEinoAgenticChatModelAgentAdapter(context.Background(), einoAgenticChatModelAgentConfig{
		Name:          "iter-limit-agent",
		Instruction:   "Use the probe tool.",
		Model:         model,
		MaxIterations: 2,
		ToolsConfig: adk.ToolsConfig{
			ToolsNodeConfig: compose.ToolsNodeConfig{Tools: []tool.BaseTool{iterationLimitSuccessTool{}}},
		},
	})
	if err != nil {
		t.Fatalf("newEinoAgenticChatModelAgentAdapter: %v", err)
	}

	var eventTypes []string
	result, runErr := runEinoADKAgentLoop(context.Background(), &einoADKRunLoopArgs{
		OrchMode:             "eino_single",
		OrchestratorName:     "iter-limit-agent",
		ConversationID:       "conv-iter-limit",
		Progress:             func(eventType, _ string, _ interface{}) { eventTypes = append(eventTypes, eventType) },
		DA:                   agent,
		MaxIterations:        2,
		EmptyResponseMessage: "empty",
	}, []*schema.Message{schema.UserMessage("scan the target")})
	if runErr != nil {
		t.Fatalf("runErr = %v, want nil partial result", runErr)
	}
	if result == nil || result.Status != RunStatusIterationLimitReached {
		t.Fatalf("result = %#v, want status %q", result, RunStatusIterationLimitReached)
	}
	if !strings.Contains(result.Response, "maximum iteration limit") {
		t.Fatalf("response = %q, want iteration limit explanation", result.Response)
	}
	if !containsString(eventTypes, RunStatusIterationLimitReached) {
		t.Fatalf("events = %#v, want %s", eventTypes, RunStatusIterationLimitReached)
	}
}
