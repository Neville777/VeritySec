package multiagent

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"veritysec/internal/einomcp"
	"veritysec/internal/security"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
)

func infraFailureResultMessage(callID, toolName, detail string) *schema.AgenticMessage {
	text := einomcp.ToolErrorPrefix + security.InfrastructureFailureMarker + "\n" + detail
	return &schema.AgenticMessage{
		Role: schema.AgenticRoleTypeUser,
		ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.FunctionToolResult{
			CallID: callID,
			Name:   toolName,
			Content: []*schema.FunctionToolResultContentBlock{{
				Type: schema.FunctionToolResultContentBlockTypeText,
				Text: &schema.UserInputText{Text: text},
			}},
		})},
	}
}

func successResultMessage(callID, toolName string) *schema.AgenticMessage {
	return &schema.AgenticMessage{
		Role: schema.AgenticRoleTypeUser,
		ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.FunctionToolResult{
			CallID: callID,
			Name:   toolName,
			Content: []*schema.FunctionToolResultContentBlock{{
				Type: schema.FunctionToolResultContentBlockTypeText,
				Text: &schema.UserInputText{Text: "ok"},
			}},
		})},
	}
}

func TestInfrastructureGuardTripsAcrossDifferentTools(t *testing.T) {
	guard := newRunInfrastructureGuard(nil)
	state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{
		Messages: []*schema.AgenticMessage{
			schema.UserAgenticMessage("scan the target"),
			// Historical failure from an earlier turn must not count for this run.
			infraFailureResultMessage("old-call", "old_tool", "old failure"),
		},
	}
	if _, _, err := guard.Middleware().BeforeModelRewriteState(context.Background(), state, nil); err != nil {
		t.Fatalf("initial history should not trip guard: %v", err)
	}

	state.Messages = append(state.Messages, infraFailureResultMessage("c1", "nmap", "Unable to find image 'veritysec-tools:latest'"))
	if _, _, err := guard.Middleware().BeforeModelRewriteState(context.Background(), state, nil); err != nil {
		t.Fatalf("first failure should not trip guard: %v", err)
	}
	state.Messages = append(state.Messages, infraFailureResultMessage("c2", "subfinder", "Unable to find image 'veritysec-tools:latest'"))
	if _, _, err := guard.Middleware().BeforeModelRewriteState(context.Background(), state, nil); err != nil {
		t.Fatalf("second failure should not trip guard: %v", err)
	}
	state.Messages = append(state.Messages, infraFailureResultMessage("c3", "wafw00f", "Unable to find image 'veritysec-tools:latest'"))
	_, _, err := guard.Middleware().BeforeModelRewriteState(context.Background(), state, nil)
	if !errors.Is(err, errRunInfrastructureUnavailable) {
		t.Fatalf("third failure error = %v, want infrastructure unavailable", err)
	}
	snap := guard.Snapshot()
	if snap.Consecutive != 3 || snap.Total != 3 || snap.LastTool != "wafw00f" {
		t.Fatalf("snapshot = %+v, want 3 consecutive failures from wafw00f", snap)
	}
}

func TestInfrastructureGuardCountsInterleavedFailures(t *testing.T) {
	guard := newRunInfrastructureGuard(nil)
	state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{}
	_, _, _ = guard.Middleware().BeforeModelRewriteState(context.Background(), state, nil)

	for step := 1; step <= infrastructureFailureTotalLimit; step++ {
		state.Messages = append(state.Messages,
			infraFailureResultMessage("fail-"+string(rune('a'+step)), "tool-"+string(rune('a'+step)), "docker daemon is not running"),
			successResultMessage("ok-"+string(rune('a'+step)), "web_fetch"),
		)
		_, _, err := guard.Middleware().BeforeModelRewriteState(context.Background(), state, nil)
		if step < infrastructureFailureTotalLimit {
			if err != nil {
				t.Fatalf("step %d tripped early: %v", step, err)
			}
			if got := guard.Snapshot().Consecutive; got != 0 {
				t.Fatalf("step %d consecutive = %d, want 0 after success", step, got)
			}
			continue
		}
		if !errors.Is(err, errRunInfrastructureUnavailable) {
			t.Fatalf("final total failure error = %v, want infrastructure unavailable", err)
		}
	}
	if snap := guard.Snapshot(); snap.Total != infrastructureFailureTotalLimit {
		t.Fatalf("total = %d, want %d", snap.Total, infrastructureFailureTotalLimit)
	}
}

func TestInfrastructureGuardIgnoresDuplicateToolResult(t *testing.T) {
	guard := newRunInfrastructureGuard(nil)
	state := &adk.TypedChatModelAgentState[*schema.AgenticMessage]{}
	_, _, _ = guard.Middleware().BeforeModelRewriteState(context.Background(), state, nil)
	state.Messages = append(state.Messages, infraFailureResultMessage("same-call", "nmap", "failed"))
	for i := 0; i < 5; i++ {
		_, _, _ = guard.Middleware().BeforeModelRewriteState(context.Background(), state, nil)
	}
	if snap := guard.Snapshot(); snap.Total != 1 || snap.Consecutive != 1 {
		t.Fatalf("snapshot = %+v, duplicate result should count once", snap)
	}
}

type infrastructureFailingTool struct {
	name  string
	calls atomic.Int32
}

func (t *infrastructureFailingTool) Info(context.Context) (*schema.ToolInfo, error) {
	return &schema.ToolInfo{
		Name:        t.name,
		Desc:        "Fails because the container runtime is unavailable",
		ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{}),
	}, nil
}

func (t *infrastructureFailingTool) InvokableRun(context.Context, string, ...tool.Option) (string, error) {
	t.calls.Add(1)
	return einomcp.ToolErrorPrefix + security.InfrastructureFailureMarker + "\nUnable to find image 'veritysec-tools:latest' locally", nil
}

func TestRunLoopStopsBeforeNextModelCallAfterInfrastructureFailures(t *testing.T) {
	model := &scriptedModel{reply: func(call int) *schema.AgenticMessage {
		switch call {
		case 1, 2, 3:
			name := []string{"fail_one", "fail_two", "fail_three"}[call-1]
			return toolCallReply("call-"+name, name, "{}")
		default:
			return textReply("should not be reached")
		}
	}}
	tools := []tool.BaseTool{
		&infrastructureFailingTool{name: "fail_one"},
		&infrastructureFailingTool{name: "fail_two"},
		&infrastructureFailingTool{name: "fail_three"},
	}
	guard := newRunInfrastructureGuard(nil)
	agent, err := newEinoAgenticChatModelAgentAdapter(context.Background(), einoAgenticChatModelAgentConfig{
		Name:          "infra-guard-agent",
		Instruction:   "Use the available tools.",
		Model:         model,
		MaxIterations: 20,
		ToolsConfig: adk.ToolsConfig{
			ToolsNodeConfig: compose.ToolsNodeConfig{Tools: tools},
		},
		Handlers: []adk.TypedChatModelAgentMiddleware[*schema.AgenticMessage]{guard.Middleware()},
	})
	if err != nil {
		t.Fatalf("newEinoAgenticChatModelAgentAdapter: %v", err)
	}

	var eventTypes []string
	result, runErr := runEinoADKAgentLoop(context.Background(), &einoADKRunLoopArgs{
		OrchMode:             "eino_single",
		OrchestratorName:     "infra-guard-agent",
		ConversationID:       "conv-infra-guard",
		Progress:             func(eventType, _ string, _ interface{}) { eventTypes = append(eventTypes, eventType) },
		DA:                   agent,
		InfrastructureGuard:  guard,
		EmptyResponseMessage: "empty",
	}, []*schema.Message{schema.UserMessage("scan the target")})
	if runErr != nil {
		t.Fatalf("run error: %v", runErr)
	}
	if result == nil {
		t.Fatal("result is nil")
	}
	if result.Status != RunStatusInfrastructureUnavailable {
		t.Fatalf("status = %q, want %q", result.Status, RunStatusInfrastructureUnavailable)
	}
	if !strings.Contains(result.Response, "Run stopped") || !strings.Contains(result.Response, "Unable to find image") {
		t.Fatalf("response = %q, want infrastructure explanation", result.Response)
	}
	if modelCallCount := len(model.inputs); modelCallCount != 3 {
		t.Fatalf("model calls = %d, want 3 (breaker should prevent the next call)", modelCallCount)
	}
	if !containsString(eventTypes, RunStatusInfrastructureUnavailable) {
		t.Fatalf("events = %#v, want %s", eventTypes, RunStatusInfrastructureUnavailable)
	}
}
