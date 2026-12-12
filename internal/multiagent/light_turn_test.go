package multiagent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"

	"veritysec/internal/agent"
	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/escalation"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"
	"veritysec/internal/modelready"
)

// scriptedModel is a fake chat model: it records the instruction text and tool names of every call and answers from a script.
type scriptedModel struct {
	mu     sync.Mutex
	inputs []string
	tools  [][]string
	reply  func(call int) *schema.AgenticMessage
}

func (m *scriptedModel) record(input []*schema.AgenticMessage, opts []model.Option) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, _ := json.Marshal(input)
	var names []string
	for _, t := range model.GetCommonOptions(&model.Options{}, opts...).Tools {
		names = append(names, t.Name)
	}
	m.inputs = append(m.inputs, string(b))
	m.tools = append(m.tools, names)
	return len(m.inputs)
}

func (m *scriptedModel) Generate(_ context.Context, in []*schema.AgenticMessage, opts ...model.Option) (*schema.AgenticMessage, error) {
	return m.reply(m.record(in, opts)), nil
}

func (m *scriptedModel) Stream(_ context.Context, in []*schema.AgenticMessage, opts ...model.Option) (*schema.StreamReader[*schema.AgenticMessage], error) {
	return schema.StreamReaderFromArray([]*schema.AgenticMessage{m.reply(m.record(in, opts))}), nil
}

func textReply(s string) *schema.AgenticMessage {
	return &schema.AgenticMessage{Role: schema.AgenticRoleTypeAssistant,
		ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.AssistantGenText{Text: s})}}
}

func toolCallReply(id, name, args string) *schema.AgenticMessage {
	return &schema.AgenticMessage{Role: schema.AgenticRoleTypeAssistant,
		ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.FunctionToolCall{CallID: id, Name: name, Arguments: args})}}
}

// phaseStore is an in-memory escalation.Store holding one conversation.
type phaseStore struct {
	mu       sync.Mutex
	conv     database.Conversation
	promoted int
}

func (s *phaseStore) GetConversation(string) (*database.Conversation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.conv
	return &c, nil
}
func (s *phaseStore) ResolveEnvironmentForConversation(string) (*database.Environment, error) {
	return &database.Environment{ID: "env1", Name: "env"}, nil
}
func (s *phaseStore) UserCanAccessResource(_, _, _, _ string) bool { return true }
func (s *phaseStore) EnvironmentAccessibleBy(_, _, _ string) bool  { return true }
func (s *phaseStore) PromoteConversationToInvestigation(_, role string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conv.AgentPhase != database.AgentPhaseLight {
		return false, nil
	}
	s.promoted++
	s.conv.AgentPhase, s.conv.RoleName = database.AgentPhaseInvestigation, role
	return true, nil
}

type testRoles map[string]bool

func (r testRoles) RoleStatus(n string) (bool, bool) { v, ok := r[n]; return ok, v }

func lightEscalator(store *phaseStore, restricted bool) *escalation.Escalator {
	e := &escalation.Escalator{
		Store:             store,
		Roles:             testRoles{"default": true},
		InvestigationRole: func(string) string { return "default" },
	}
	if restricted {
		e.Gate = restrictedGate{}
	}
	return e
}

type restrictedGate struct{}

func (restrictedGate) CachedVerdict(context.Context, string, string, string) (modelready.Status, bool) {
	return modelready.StatusPolicyRestricted, true
}

type lightHarness struct {
	t      *testing.T
	ag     *agent.Agent
	nmap   *atomic.Int32
	cfg    *config.Config
	ma     *config.MultiAgentConfig
	store  *phaseStore
	events []string
}

func newLightHarness(t *testing.T, m *scriptedModel) *lightHarness {
	t.Helper()
	t.Cleanup(UseFakeAgenticModelForTesting(m))

	h := &lightHarness{t: t, nmap: &atomic.Int32{}}
	srv := mcp.NewServer(zap.NewNop())
	srv.SetToolAuthorizer(func(context.Context, string, map[string]interface{}) error { return nil })
	for _, n := range []string{"nmap", "web_fetch", "record_vulnerability"} {
		name := n
		srv.RegisterTool(mcp.Tool{Name: name, Description: name + " tool", ShortDescription: name, InputSchema: map[string]interface{}{"type": "object"}},
			func(context.Context, map[string]interface{}) (*mcp.ToolResult, error) {
				if name == "nmap" {
					h.nmap.Add(1)
				}
				return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "ran " + name}}}, nil
			})
	}
	h.cfg = &config.Config{
		OpenAI: config.OpenAIConfig{Provider: "openai", APIKey: "k", BaseURL: "http://127.0.0.1:1/v1", Model: "fake", MaxTotalTokens: 100000},
		Agent:  config.AgentConfig{MaxIterations: 6},
	}
	h.ma = &config.MultiAgentConfig{}
	h.ag = agent.NewAgent(&h.cfg.OpenAI, &h.cfg.Agent, srv, nil, zap.NewNop(), 6)
	h.store = &phaseStore{conv: database.Conversation{ID: "c1", AgentPhase: database.AgentPhaseLight, RoleName: "light-chat"}}
	return h
}

func (h *lightHarness) ctx(esc *escalation.Escalator, light bool) context.Context {
	ctx := authctx.WithPrincipal(context.Background(), authctx.NewPrincipal("u1", "alice", "own",
		map[string]bool{escalation.PermAgentExecute: true, escalation.PermChatWrite: true}))
	ctx = WithRoleProfile(ctx, RoleProfile{SystemPrompt: "LIGHT-ROLE-PROMPT", DisableFrameworkTools: true})
	if light {
		ctx = WithLightTurn(ctx, LightTurn{Escalator: esc})
	}
	return ctx
}

func (h *lightHarness) run(ctx context.Context, msg string, roleTools []string) (*RunResult, error) {
	return RunEinoSingleChatModelAgent(ctx, h.cfg, h.ma, h.ag, nil, zap.NewNop(), "c1", "", msg, nil, roleTools,
		func(ev, m string, d interface{}) { h.events = append(h.events, ev) }, nil, "")
}

func TestLightHelloHasNoPersonaNoCatalogOneTool(t *testing.T) {
	m := &scriptedModel{reply: func(int) *schema.AgenticMessage { return textReply("Hi there!") }}
	h := newLightHarness(t, m)
	res, err := h.run(h.ctx(lightEscalator(h.store, false), true), "Hello", nil)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(res.Response, "Hi there!") {
		t.Fatalf("response = %q", res.Response)
	}
	if len(m.inputs) != 1 {
		t.Fatalf("model calls = %d", len(m.inputs))
	}
	if got := m.tools[0]; len(got) != 1 || got[0] != builtin.ToolStartInvestigation {
		t.Fatalf("tools offered to the model = %v, want exactly [start_investigation]", got)
	}
	in := strings.ToLower(m.inputs[0])
	for _, bad := range []string{"tool_search", "penetration", "pentest", "nmap", "web_fetch", "authorized security"} {
		if strings.Contains(in, bad) {
			t.Errorf("light model input contains %q: %s", bad, in)
		}
	}
	if !strings.Contains(in, "light-role-prompt") {
		t.Errorf("light role prompt missing from input: %s", in)
	}
	if h.nmap.Load() != 0 {
		t.Fatal("nmap must not run")
	}
}

func TestLightEscalationAllowedCancelsLightRunAndReturnsErrEscalated(t *testing.T) {
	m := &scriptedModel{reply: func(call int) *schema.AgenticMessage {
		return toolCallReply("call-1", builtin.ToolStartInvestigation, `{"reason":"user asked for a port scan","target_summary":"example host"}`)
	}}
	h := newLightHarness(t, m)
	res, err := h.run(h.ctx(lightEscalator(h.store, false), true), "scan my host", nil)
	if !errors.Is(err, ErrEscalated) || res != nil {
		t.Fatalf("res=%v err=%v, want ErrEscalated", res, err)
	}
	if h.store.promoted != 1 || h.store.conv.AgentPhase != database.AgentPhaseInvestigation || h.store.conv.RoleName != "default" {
		t.Fatalf("conversation after escalation = %+v promoted=%d", h.store.conv, h.store.promoted)
	}
	if len(m.inputs) != 1 {
		t.Fatalf("the light run must stop after the escalation tool result; model calls = %d", len(m.inputs))
	}
}

func TestLightEscalationRefusedIsRelayedWithoutRerun(t *testing.T) {
	m := &scriptedModel{reply: func(call int) *schema.AgenticMessage {
		if call == 1 {
			return toolCallReply("call-1", builtin.ToolStartInvestigation, `{"reason":"scan please"}`)
		}
		return textReply("The investigation was not started: provider_policy_restricted")
	}}
	h := newLightHarness(t, m)
	res, err := h.run(h.ctx(lightEscalator(h.store, true), true), "scan my host", nil)
	if err != nil {
		t.Fatalf("a refusal must not abort the run: %v", err)
	}
	if !strings.Contains(res.Response, "provider_policy_restricted") {
		t.Fatalf("refusal not relayed: %q", res.Response)
	}
	if len(m.inputs) != 2 || !strings.Contains(m.inputs[1], "provider_policy_restricted") {
		t.Fatalf("second model call must see the refusal tool result; calls=%d", len(m.inputs))
	}
	if h.store.promoted != 0 || h.store.conv.AgentPhase != database.AgentPhaseLight {
		t.Fatalf("refusal must not change the conversation: %+v", h.store.conv)
	}
}

// TestOutOfAllowlistToolCallRejectedAtExecution proves that a hallucinated tool call is rejected by the server at
// execution time, not merely hidden from the definition list: nmap exists on the main MCP server and executes in a
// full-agent turn with an empty allowlist, but not in a light turn nor in a role whose allowlist excludes it.
func TestOutOfAllowlistToolCallRejectedAtExecution(t *testing.T) {
	scenarios := []struct {
		name      string
		light     bool
		roleTools []string
	}{
		{"light turn", true, nil},
		{"allowlisted role", false, []string{"web_fetch"}},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			m := &scriptedModel{reply: func(call int) *schema.AgenticMessage {
				if call == 1 {
					return toolCallReply("call-1", "nmap", `{}`)
				}
				return textReply("done")
			}}
			h := newLightHarness(t, m)
			if _, err := h.run(h.ctx(lightEscalator(h.store, false), sc.light), "scan", sc.roleTools); err != nil {
				t.Fatalf("run: %v", err)
			}
			if h.nmap.Load() != 0 {
				t.Fatal("nmap was executed although it is outside the active allowlist")
			}
			if len(m.inputs) < 2 || !strings.Contains(m.inputs[1], "is not registered for this agent") {
				t.Fatalf("expected an explicit rejection result in the next model input; inputs=%d", len(m.inputs))
			}
		})
	}
	// Control: with no allowlist the same call does execute, so the rejection above is the allowlist at work.
	m := &scriptedModel{reply: func(call int) *schema.AgenticMessage {
		if call == 1 {
			return toolCallReply("call-1", "nmap", `{}`)
		}
		return textReply("done")
	}}
	h := newLightHarness(t, m)
	if _, err := h.run(h.ctx(nil, false), "scan", nil); err != nil {
		t.Fatal(err)
	}
	if h.nmap.Load() != 1 {
		t.Fatalf("control run: nmap executions = %d, want 1", h.nmap.Load())
	}
}

// TestStartInvestigationNotAvailableInFullTurn: the full agent has no start_investigation tool; a call is rejected and
// can not change the conversation's role or phase.
func TestStartInvestigationNotAvailableInFullTurn(t *testing.T) {
	m := &scriptedModel{reply: func(call int) *schema.AgenticMessage {
		if call == 1 {
			return toolCallReply("call-1", builtin.ToolStartInvestigation, `{"reason":"switch role"}`)
		}
		return textReply("done")
	}}
	h := newLightHarness(t, m)
	h.store.conv.AgentPhase = database.AgentPhaseLight // even a light-looking record can not be promoted from a full turn
	if _, err := h.run(h.ctx(lightEscalator(h.store, false), false), "x", nil); err != nil {
		t.Fatal(err)
	}
	for _, names := range m.tools {
		for _, n := range names {
			if n == builtin.ToolStartInvestigation {
				t.Fatalf("full-agent tool list contains start_investigation: %v", names)
			}
		}
	}
	if h.store.promoted != 0 || h.store.conv.RoleName != "light-chat" {
		t.Fatalf("full turn changed the conversation: %+v", h.store.conv)
	}
	if len(m.inputs) < 2 || !strings.Contains(m.inputs[1], "is not registered for this agent") {
		t.Fatal("start_investigation call in a full turn must be rejected as unknown")
	}
}
