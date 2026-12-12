package handler

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"veritysec/internal/agent"
	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/escalation"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"
	"veritysec/internal/modelready"
	"veritysec/internal/multiagent"
	"veritysec/internal/security"
)

type phaseModel struct {
	mu     sync.Mutex
	inputs []string
	tools  [][]string
	reply  func(call int) *schema.AgenticMessage
}

func (m *phaseModel) record(in []*schema.AgenticMessage, opts []model.Option) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, _ := json.Marshal(in)
	var names []string
	for _, t := range model.GetCommonOptions(&model.Options{}, opts...).Tools {
		names = append(names, t.Name)
	}
	m.inputs, m.tools = append(m.inputs, string(b)), append(m.tools, names)
	return len(m.inputs)
}
func (m *phaseModel) Generate(_ context.Context, in []*schema.AgenticMessage, o ...model.Option) (*schema.AgenticMessage, error) {
	return m.reply(m.record(in, o)), nil
}
func (m *phaseModel) Stream(_ context.Context, in []*schema.AgenticMessage, o ...model.Option) (*schema.StreamReader[*schema.AgenticMessage], error) {
	return schema.StreamReaderFromArray([]*schema.AgenticMessage{m.reply(m.record(in, o))}), nil
}

func phaseText(s string) *schema.AgenticMessage {
	return &schema.AgenticMessage{Role: schema.AgenticRoleTypeAssistant,
		ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.AssistantGenText{Text: s})}}
}
func phaseToolCall(name, args string) *schema.AgenticMessage {
	return &schema.AgenticMessage{Role: schema.AgenticRoleTypeAssistant,
		ContentBlocks: []*schema.ContentBlock{schema.NewContentBlock(&schema.FunctionToolCall{CallID: "call-1", Name: name, Arguments: args})}}
}

type restrictedProvider struct{}

func (restrictedProvider) CachedVerdict(context.Context, string, string, string) (modelready.Status, bool) {
	return modelready.StatusPolicyRestricted, true
}

type phaseFixture struct {
	t      *testing.T
	dbPath string
	db     *database.DB
	cfg    *config.Config
	h      *AgentHandler
	userID string
}

func lightPhaseConfig() *config.Config {
	return &config.Config{
		OpenAI: config.OpenAIConfig{Provider: "openai", APIKey: "k", BaseURL: "http://127.0.0.1:1/v1", Model: "fake", MaxTotalTokens: 100000},
		Agent:  config.AgentConfig{MaxIterations: 6},
		AI: config.AIConfig{DefaultChannel: "light", Channels: map[string]config.AIChannelConfig{
			"light": {Provider: "openai", APIKey: "k", BaseURL: "http://127.0.0.1:1/v1", Model: "fake", DefaultRole: "light-chat", InvestigationRole: "inv-role"},
			"plain": {Provider: "openai", APIKey: "k", BaseURL: "http://127.0.0.1:1/v1", Model: "fake"},
		}},
		Roles: map[string]config.RoleConfig{
			"light-chat": {Name: "light-chat", Enabled: true, SystemPrompt: "LIGHT-ROLE-PROMPT", DisableFrameworkTools: true},
			"inv-role":   {Name: "inv-role", Enabled: true, SystemPrompt: "INVESTIGATION-ROLE-PROMPT", DisableFrameworkTools: true, Tools: []string{"web_fetch"}},
			"explicit":   {Name: "explicit", Enabled: true, Tools: []string{"web_fetch"}},
		},
	}
}

func newPhaseFixture(t *testing.T) *phaseFixture {
	t.Helper()
	f := &phaseFixture{t: t, dbPath: filepath.Join(t.TempDir(), "phase.db"), cfg: lightPhaseConfig()}
	f.openDB()
	user, err := f.db.CreateRBACUser("operator1", "Operator", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.userID = user.ID
	f.buildHandler()
	return f
}

func (f *phaseFixture) openDB() {
	db, err := database.NewDB(f.dbPath, zap.NewNop())
	if err != nil {
		f.t.Fatalf("NewDB: %v", err)
	}
	f.t.Cleanup(func() { _ = db.Close() })
	f.db = db
}

// buildHandler creates a fresh handler instance (also used to simulate a restart).
func (f *phaseFixture) buildHandler() {
	srv := mcp.NewServer(zap.NewNop())
	srv.SetToolAuthorizer(func(context.Context, string, map[string]interface{}) error { return nil })
	for _, n := range []string{"nmap", "web_fetch"} {
		srv.RegisterTool(mcp.Tool{Name: n, Description: n, ShortDescription: n, InputSchema: map[string]interface{}{"type": "object"}},
			func(context.Context, map[string]interface{}) (*mcp.ToolResult, error) {
				return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "ok"}}}, nil
			})
	}
	ag := agent.NewAgent(&f.cfg.OpenAI, &f.cfg.Agent, srv, nil, zap.NewNop(), 6)
	f.h = &AgentHandler{agent: ag, db: f.db, logger: zap.NewNop(), config: f.cfg, tasks: NewAgentTaskManager()}
	f.h.escalator = &escalation.Escalator{
		Store:             f.db,
		Roles:             escalation.RolesFromConfig(func() map[string]config.RoleConfig { return f.cfg.Roles }),
		InvestigationRole: func(ch string) string { return f.cfg.AI.ChannelInvestigationRole(ch) },
	}
}

func (f *phaseFixture) ginCtx() *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/api/eino-agent", nil)
	c.Set(security.ContextSessionKey, security.Session{UserID: f.userID, Username: "operator1", Scope: database.RBACScopeAssigned,
		Permissions: map[string]bool{"chat:write": true, "agent:execute": true}})
	return c
}

func (f *phaseFixture) prepare(req ChatRequest, source string) *multiAgentPrepared {
	f.t.Helper()
	prep, err := f.h.prepareMultiAgentSession(&req, f.ginCtx(), source)
	if err != nil {
		f.t.Fatalf("prepare: %v", err)
	}
	return prep
}

func (f *phaseFixture) runCtx() context.Context {
	return authctx.WithPrincipal(context.Background(), authctx.NewPrincipal(f.userID, "operator1", database.RBACScopeAssigned,
		map[string]bool{"chat:write": true, "agent:execute": true}))
}

func (f *phaseFixture) convState(id string) (role, phase string) {
	f.t.Helper()
	c, err := f.db.GetConversation(id)
	if err != nil {
		f.t.Fatal(err)
	}
	return c.RoleName, c.AgentPhase
}

func TestNewConversationOnLightChannelPersistsLightRoleAndPhase(t *testing.T) {
	f := newPhaseFixture(t)
	prep := f.prepare(ChatRequest{Message: "Hello", AIChannelID: "light"}, "eino_agent_stream")
	if role, phase := f.convState(prep.ConversationID); role != "light-chat" || phase != database.AgentPhaseLight {
		t.Fatalf("persisted role/phase = %q/%q", role, phase)
	}
	if prep.Phase != database.AgentPhaseLight || prep.RoleProfile.SystemPrompt != "LIGHT-ROLE-PROMPT" || len(prep.RoleTools) != 0 {
		t.Fatalf("prep = %+v", prep)
	}
	// The default channel (no channel id in the request) resolves to the same light default.
	prep2 := f.prepare(ChatRequest{Message: "Hello again"}, "eino_agent")
	if _, phase := f.convState(prep2.ConversationID); phase != database.AgentPhaseLight {
		t.Fatalf("default channel conversation phase = %q", phase)
	}
}

func TestChannelWithoutDefaultRoleBehavesAsBefore(t *testing.T) {
	f := newPhaseFixture(t)
	prep := f.prepare(ChatRequest{Message: "Hello", AIChannelID: "plain"}, "eino_agent_stream")
	role, phase := f.convState(prep.ConversationID)
	if (role != "" && role != "default") || phase != database.AgentPhaseInvestigation || prep.Phase != database.AgentPhaseInvestigation {
		t.Fatalf("role/phase = %q/%q", role, phase)
	}
	if prep.RoleProfile != (multiagent.RoleProfile{}) {
		t.Fatalf("legacy channel must use the built-in prompt, profile = %+v", prep.RoleProfile)
	}
	// Request role "default" and an explicit role are stored exactly as before.
	prep = f.prepare(ChatRequest{Message: "Hello", AIChannelID: "plain", Role: "explicit"}, "eino_agent_stream")
	if role, phase := f.convState(prep.ConversationID); role != "explicit" || phase != database.AgentPhaseInvestigation {
		t.Fatalf("explicit role on plain channel = %q/%q", role, phase)
	}
}

func TestExplicitRoleOnNewConversationSkipsLight(t *testing.T) {
	f := newPhaseFixture(t)
	prep := f.prepare(ChatRequest{Message: "scan", AIChannelID: "light", Role: "explicit"}, "eino_agent_stream")
	role, phase := f.convState(prep.ConversationID)
	if role != "explicit" || phase != database.AgentPhaseInvestigation {
		t.Fatalf("explicit role must start as investigation, got %q/%q", role, phase)
	}
	if len(prep.RoleTools) != 1 || prep.RoleTools[0] != "web_fetch" {
		t.Fatalf("role tools = %v", prep.RoleTools)
	}
	// "default" / "" mean no explicit choice; the channel's own default role (selector remembering it) stays light.
	for _, r := range []string{"", "default", "light-chat"} {
		p := f.prepare(ChatRequest{Message: "hi", AIChannelID: "light", Role: r}, "eino_agent_stream")
		if _, ph := f.convState(p.ConversationID); ph != database.AgentPhaseLight {
			t.Fatalf("role %q: phase = %q, want light", r, ph)
		}
	}
	// Non-interactive/other sources never start light.
	p := f.prepare(ChatRequest{Message: "hi", AIChannelID: "light"}, "multi_agent_stream")
	if _, ph := f.convState(p.ConversationID); ph != database.AgentPhaseInvestigation {
		t.Fatalf("multi-agent source phase = %q", ph)
	}
}

func TestPhaseAndRoleSurviveRestartAndConfigChange(t *testing.T) {
	f := newPhaseFixture(t)
	prep := f.prepare(ChatRequest{Message: "Hello", AIChannelID: "light"}, "eino_agent_stream")
	id := prep.ConversationID

	// "Restart": reopen the database file and build a new handler.
	_ = f.db.Close()
	f.openDB()
	f.buildHandler()
	// Config change: the channel no longer has default_role and the light role's prompt changed.
	f.cfg.AI.Channels["light"] = config.AIChannelConfig{Provider: "openai", APIKey: "k", BaseURL: "http://127.0.0.1:1/v1", Model: "fake"}
	r := f.cfg.Roles["light-chat"]
	r.SystemPrompt = "CHANGED-PROMPT"
	f.cfg.Roles["light-chat"] = r

	// The UI may send a different role selector value; the persisted light role/phase still governs.
	next := f.prepare(ChatRequest{Message: "still here", ConversationID: id, AIChannelID: "light", Role: "explicit"}, "eino_agent_stream")
	if role, phase := f.convState(id); role != "light-chat" || phase != database.AgentPhaseLight {
		t.Fatalf("after restart + config change: %q/%q", role, phase)
	}
	if next.Phase != database.AgentPhaseLight || next.RoleName != "light-chat" || next.RoleProfile.SystemPrompt != "CHANGED-PROMPT" {
		t.Fatalf("prep = %+v", next)
	}
	// Non single-agent endpoints refuse to run a light conversation (they have no escalation path).
	req := ChatRequest{Message: "x", ConversationID: id}
	if _, err := f.h.prepareMultiAgentSession(&req, f.ginCtx(), "multi_agent_stream"); err == nil {
		t.Fatal("multi-agent endpoint must not run a light conversation")
	}
}

func TestEscalatedConversationKeepsInvestigationRoleWhenSelectorEmpty(t *testing.T) {
	f := newPhaseFixture(t)
	prep := f.prepare(ChatRequest{Message: "Hello", AIChannelID: "light"}, "eino_agent_stream")
	if ok, err := f.db.PromoteConversationToInvestigation(prep.ConversationID, "inv-role"); err != nil || !ok {
		t.Fatalf("promote: %v %v", ok, err)
	}
	next := f.prepare(ChatRequest{Message: "go on", ConversationID: prep.ConversationID, AIChannelID: "light", Role: ""}, "eino_agent_stream")
	if role, phase := f.convState(prep.ConversationID); role != "inv-role" || phase != database.AgentPhaseInvestigation {
		t.Fatalf("%q/%q", role, phase)
	}
	if next.RoleProfile.SystemPrompt != "INVESTIGATION-ROLE-PROMPT" {
		t.Fatalf("profile = %+v", next.RoleProfile)
	}
}

func TestLightHelloRequestAndEscalationRerunOnce(t *testing.T) {
	f := newPhaseFixture(t)
	m := &phaseModel{reply: func(call int) *schema.AgenticMessage {
		switch call {
		case 1: // light turn: hello
			return phaseText("Hi!")
		case 2: // light turn: scan request -> propose escalation
			return phaseToolCall(builtin.ToolStartInvestigation, `{"reason":"scan request","target_summary":"example"}`)
		default: // investigation run; it tries to escalate again (must be impossible) and then answers
			if call == 3 {
				return phaseToolCall(builtin.ToolStartInvestigation, `{"reason":"again"}`)
			}
			return phaseText("investigating")
		}
	}}
	t.Cleanup(multiagent.UseFakeAgenticModelForTesting(m))

	// Turn 1: hello in a new light conversation.
	prep := f.prepare(ChatRequest{Message: "Hello", AIChannelID: "light"}, "eino_agent")
	st := newSingleTurnRole(prep, "light")
	res, err := f.h.runEinoSingleTurn(f.runCtx(), f.cfg, st, prep.ConversationID, prep.FinalMessage, prep.History, nil, nil)
	if err != nil || !strings.Contains(res.Response, "Hi!") {
		t.Fatalf("hello: %v %+v", err, res)
	}
	in := strings.ToLower(m.inputs[0])
	if len(m.tools[0]) != 1 || m.tools[0][0] != builtin.ToolStartInvestigation {
		t.Fatalf("hello tools = %v", m.tools[0])
	}
	for _, bad := range []string{"tool_search", "penetration", "pentest", "nmap", "web_fetch", "authorized security"} {
		if strings.Contains(in, bad) {
			t.Errorf("hello input contains %q", bad)
		}
	}
	if !strings.Contains(in, "light-role-prompt") {
		t.Error("light role prompt missing")
	}

	// Turn 2: scan request -> escalation allowed -> the SAME message re-runs once as an investigation.
	prep2 := f.prepare(ChatRequest{Message: "scan example.com", ConversationID: prep.ConversationID, AIChannelID: "light"}, "eino_agent")
	st2 := newSingleTurnRole(prep2, "light")
	var events []map[string]interface{}
	progress := func(ev, msg string, data interface{}) {
		if d, ok := data.(map[string]interface{}); ok && d["source"] == "agent_phase" {
			events = append(events, d)
		}
	}
	res, err = f.h.runEinoSingleTurn(f.runCtx(), f.cfg, st2, prep2.ConversationID, prep2.FinalMessage, prep2.History, progress, nil)
	if err != nil {
		t.Fatalf("escalation turn: %v", err)
	}
	if !strings.Contains(res.Response, "investigating") {
		t.Fatalf("response = %q", res.Response)
	}
	if role, phase := f.convState(prep.ConversationID); role != "inv-role" || phase != database.AgentPhaseInvestigation {
		t.Fatalf("persisted after escalation: %q/%q", role, phase)
	}
	if len(events) != 1 || events[0]["agentPhase"] != database.AgentPhaseInvestigation || events[0]["roleName"] != "inv-role" {
		t.Fatalf("agent switch events = %v", events)
	}
	// Model calls: 1 hello, 2 light proposal, 3 investigation (first), 4 investigation (after rejected call).
	if len(m.inputs) != 4 {
		t.Fatalf("model calls = %d, want 4 (re-run happened exactly once)", len(m.inputs))
	}
	inv := m.inputs[2]
	if !strings.Contains(inv, "INVESTIGATION-ROLE-PROMPT") || strings.Contains(inv, "LIGHT-ROLE-PROMPT") {
		t.Fatalf("investigation run must use the investigation role prompt only: %s", inv)
	}
	if strings.Count(inv, "scan example.com") != 1 {
		t.Fatalf("the user message must appear exactly once in the investigation input: %s", inv)
	}
	if strings.Contains(inv, builtin.ToolStartInvestigation+`\"`) && strings.Contains(inv, `"role":"tool"`) {
		t.Fatalf("light run's tool call/result leaked into the investigation history: %s", inv)
	}
	if got := m.tools[2]; len(got) != 1 || got[0] != "web_fetch" {
		t.Fatalf("investigation tools = %v, want the role allowlist [web_fetch] (no start_investigation)", got)
	}
	if !st2.Escalated || st2.Phase != database.AgentPhaseInvestigation {
		t.Fatalf("turn state = %+v", st2)
	}
	// The investigation run could call start_investigation, but it is unregistered there: rejected, role unchanged.
	if !strings.Contains(m.inputs[3], "is not registered for this agent") {
		t.Fatal("start_investigation in the investigation run must be rejected")
	}
	if role, _ := f.convState(prep.ConversationID); role != "inv-role" {
		t.Fatalf("role changed to %q", role)
	}

	// (i) The cap: a state that already used its re-run does not escalate a second time.
	capped := &singleTurnRole{Phase: database.AgentPhaseLight, Profile: prep.RoleProfile, Channel: "light", Escalated: true}
	if err := f.db.SetConversationAgentPhase(prep.ConversationID, database.AgentPhaseLight); err != nil {
		t.Fatal(err)
	}
	m.reply = func(int) *schema.AgenticMessage {
		return phaseToolCall(builtin.ToolStartInvestigation, `{"reason":"again"}`)
	}
	if _, err := f.h.runEinoSingleTurn(f.runCtx(), f.cfg, capped, prep.ConversationID, "scan again", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("second re-run must be refused, got %v", err)
	}
}

func TestEscalationRefusalIsRelayedAndNotRerun(t *testing.T) {
	f := newPhaseFixture(t)
	f.h.escalator.Gate = restrictedProvider{}
	m := &phaseModel{reply: func(call int) *schema.AgenticMessage {
		if call == 1 {
			return phaseToolCall(builtin.ToolStartInvestigation, `{"reason":"scan request"}`)
		}
		return phaseText("I could not start it: provider_policy_restricted")
	}}
	t.Cleanup(multiagent.UseFakeAgenticModelForTesting(m))
	prep := f.prepare(ChatRequest{Message: "scan example.com", AIChannelID: "light"}, "eino_agent")
	st := newSingleTurnRole(prep, "light")
	res, err := f.h.runEinoSingleTurn(f.runCtx(), f.cfg, st, prep.ConversationID, prep.FinalMessage, prep.History, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Response, "provider_policy_restricted") || len(m.inputs) != 2 || st.Escalated {
		t.Fatalf("response=%q calls=%d escalated=%v", res.Response, len(m.inputs), st.Escalated)
	}
	if !strings.Contains(m.inputs[1], "provider_policy_restricted") {
		t.Fatal("the model must see the refusal reason in the tool result")
	}
	if role, phase := f.convState(prep.ConversationID); role != "light-chat" || phase != database.AgentPhaseLight {
		t.Fatalf("refusal changed the conversation: %q/%q", role, phase)
	}
}

func TestEscalationUpdatesAuthorRoleAndGivesRerunItsParticipantWorkspace(t *testing.T) {
	for _, framework := range []bool{true, false} {
		f := newPhaseFixture(t)
		inv := f.cfg.Roles["inv-role"]
		inv.DisableFrameworkTools = !framework
		f.cfg.Roles["inv-role"] = inv
		m := &phaseModel{reply: func(call int) *schema.AgenticMessage {
			if call == 1 {
				return phaseToolCall(builtin.ToolStartInvestigation, `{"reason":"scan request","target_summary":"example"}`)
			}
			return phaseText("investigating")
		}}
		restore := multiagent.UseFakeAgenticModelForTesting(m)

		prep := f.prepare(ChatRequest{Message: "scan example.com", AIChannelID: "light"}, "eino_agent")
		if prep.ParticipantID != "" {
			t.Fatalf("light turn must not get a participant workspace id, got %q", prep.ParticipantID)
		}
		if a := f.h.authorForMessage(prep.AssistantMessageID); a == nil || a.RoleName != "light-chat" {
			t.Fatalf("author before the run = %+v", a)
		}
		st := newSingleTurnRole(prep, "light")
		if _, err := f.h.runEinoSingleTurn(f.runCtx(), f.cfg, st, prep.ConversationID, prep.FinalMessage, prep.History, nil, nil); err != nil {
			t.Fatal(err)
		}
		restore()
		a := f.h.authorForMessage(prep.AssistantMessageID)
		if a == nil || a.RoleName != "inv-role" {
			t.Fatalf("author after escalation = %+v, want role inv-role", a)
		}
		if prep.RoleName != "inv-role" || prep.Phase != database.AgentPhaseInvestigation {
			t.Fatalf("prep not updated: %q/%q", prep.RoleName, prep.Phase)
		}
		if framework && prep.ParticipantID != a.ParticipantID {
			t.Fatalf("re-run participant id = %q, want %q", prep.ParticipantID, a.ParticipantID)
		}
		if !framework && prep.ParticipantID != "" {
			t.Fatalf("role without framework tools must not get a workspace id, got %q", prep.ParticipantID)
		}
		// The ACTING participant is independent of file tools: it must follow the escalated turn either way.
		if prep.ActingParticipantID == "" || prep.ActingParticipantID != a.ParticipantID {
			t.Fatalf("acting participant id after escalation = %q, want %q (framework=%v)", prep.ActingParticipantID, a.ParticipantID, framework)
		}
		parts, err := f.db.ListParticipants(prep.ConversationID)
		if err != nil || len(parts) != 1 || parts[0].RoleName != "inv-role" {
			t.Fatalf("participants = %+v err=%v (role_name follows the last role used)", parts, err)
		}
	}
}

// Regression: delegation denied every request from a role without framework tools because it read the
// FILE-workspace participant id (empty for such roles). The acting participant must be set whenever the turn has an
// assistant author, whatever the role's file tools.
func TestActingParticipantIsSetForRolesWithoutFrameworkTools(t *testing.T) {
	f := newPhaseFixture(t)
	inv := f.cfg.Roles["inv-role"]
	inv.DisableFrameworkTools = true
	f.cfg.Roles["inv-role"] = inv
	prep := f.prepare(ChatRequest{Message: "review the environment", Role: "inv-role", AIChannelID: "light"}, "eino_agent")
	if prep.Phase != database.AgentPhaseInvestigation {
		t.Fatalf("an explicit role must start in the investigation phase, got %q", prep.Phase)
	}
	if prep.ParticipantID != "" {
		t.Fatalf("no framework tools means no file workspace id, got %q", prep.ParticipantID)
	}
	a := f.h.authorForMessage(prep.AssistantMessageID)
	if a == nil || a.ParticipantID == "" {
		t.Fatalf("assistant author missing: %+v", a)
	}
	if prep.ActingParticipantID != a.ParticipantID {
		t.Fatalf("acting participant id = %q, want the author's %q", prep.ActingParticipantID, a.ParticipantID)
	}
}
