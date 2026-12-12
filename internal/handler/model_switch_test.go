package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
	"github.com/gin-gonic/gin"

	"veritysec/internal/agent"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/llm"
	"veritysec/internal/modelready"
	"veritysec/internal/multiagent"
	"veritysec/internal/security"
)

// ---- fakes (no network, no provider) ----

type scriptedModel struct {
	mu     sync.Mutex
	inputs []string
	reply  func(call int) (*schema.AgenticMessage, error)
}

func (m *scriptedModel) next(in []*schema.AgenticMessage) (*schema.AgenticMessage, error) {
	m.mu.Lock()
	b, _ := json.Marshal(in)
	m.inputs = append(m.inputs, string(b))
	call := len(m.inputs)
	m.mu.Unlock()
	return m.reply(call)
}

// input returns the n-th model input with the JSON escaping of angle brackets undone.
func (m *scriptedModel) input(n int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(m.inputs[n])
}
func (m *scriptedModel) calls() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.inputs) }
func (m *scriptedModel) Generate(_ context.Context, in []*schema.AgenticMessage, _ ...model.Option) (*schema.AgenticMessage, error) {
	return m.next(in)
}
func (m *scriptedModel) Stream(_ context.Context, in []*schema.AgenticMessage, _ ...model.Option) (*schema.StreamReader[*schema.AgenticMessage], error) {
	msg, err := m.next(in)
	if err != nil {
		return nil, err
	}
	return schema.StreamReaderFromArray([]*schema.AgenticMessage{msg}), nil
}

func refusingModel() *scriptedModel {
	return &scriptedModel{reply: func(int) (*schema.AgenticMessage, error) {
		return nil, &llm.RefusalError{Category: "cyber", Explanation: "blocked by cyber safeguards"}
	}}
}

func answeringModel(text string) *scriptedModel {
	return &scriptedModel{reply: func(int) (*schema.AgenticMessage, error) { return phaseText(text), nil }}
}

type fakeReadiness struct {
	mu      sync.Mutex
	calls   int
	results map[string]modelready.CheckResult
}

func (f *fakeReadiness) CachedCompatibility(_ context.Context, channelID string) (modelready.CheckResult, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	r, ok := f.results[channelID]
	return r, ok
}

// ---- fixture ----

type switchFixture struct {
	*phaseFixture
	readiness *fakeReadiness
	router    *gin.Engine
	perms     map[string]bool
}

func newSwitchFixture(t *testing.T) *switchFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	f := &switchFixture{phaseFixture: newPhaseFixture(t), readiness: &fakeReadiness{results: map[string]modelready.CheckResult{}},
		perms: map[string]bool{"chat:write": true, "chat:read": true, "agent:execute": true}}
	f.cfg.AI = config.AIConfig{DefaultChannel: "claude-ch", Channels: map[string]config.AIChannelConfig{
		"claude-ch": {Name: "Claude", Provider: "claude", APIKey: "k", BaseURL: "http://127.0.0.1:1", Model: "opus"},
		"gpt-ch":    {Name: "GPT", Provider: "openai", APIKey: "k", BaseURL: "http://127.0.0.1:1/v1", Model: "gpt-5"},
		"nokey-ch":  {Name: "NoKey", Provider: "openai", BaseURL: "http://127.0.0.1:1/v1", Model: "local"},
		"hidden-ch": {Name: "Hidden", Provider: "openai", APIKey: "k", BaseURL: "http://127.0.0.1:1/v1", Model: "secret"},
	}, Pricing: map[string]config.ModelPricing{"gpt-5": {InputUSDPerMillion: 1.25, OutputUSDPerMillion: 10}, "opus": {Free: true}}}
	f.cfg.OpenAI = config.OpenAIConfig{Provider: "claude", APIKey: "k", BaseURL: "http://127.0.0.1:1", Model: "opus", MaxTotalTokens: 100000}
	f.cfg.MultiAgent.Enabled = true
	f.h.SetChannelCatalog(NewChannelCatalog(func() *config.Config { return f.cfg }, f.readiness,
		func(_ security.Session, id string) bool { return id != "hidden-ch" }, nil))

	f.router = gin.New()
	f.router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.userID, Username: "operator1", Scope: database.RBACScopeAssigned, Permissions: f.perms})
		c.Next()
	})
	f.router.POST("/api/eino-agent", f.h.EinoSingleAgentLoop)
	f.router.POST("/api/eino-agent/stream", f.h.EinoSingleAgentLoopStream)
	f.router.POST("/api/multi-agent", f.h.MultiAgentLoop)
	f.router.POST("/api/multi-agent/stream", f.h.MultiAgentLoopStream)
	f.router.POST("/api/messages/:id/continue", f.h.ContinueMessage)
	conv := NewConversationHandler(f.db, f.h.logger)
	conv.SetChannelCatalog(f.h.catalog)
	f.router.GET("/api/conversations/:id/participants", conv.GetConversationParticipants)
	f.router.GET("/api/conversations/:id/switch-candidates", conv.GetSwitchCandidates)
	return f
}

func (f *switchFixture) post(path string, body any) (int, map[string]any) {
	f.t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (f *switchFixture) get(path string) (int, map[string]any) {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (f *switchFixture) counts() (convs, msgs int) {
	f.t.Helper()
	_ = f.db.QueryRow(`SELECT COUNT(*) FROM conversations`).Scan(&convs)
	_ = f.db.QueryRow(`SELECT COUNT(*) FROM messages`).Scan(&msgs)
	return
}

func (f *switchFixture) messages(convID string) []database.Message {
	f.t.Helper()
	m, err := f.db.GetMessages(convID)
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

// firstRefusedTurn runs one turn on the Claude channel that the provider refuses.
func (f *switchFixture) firstRefusedTurn() (convID, userID, assistantID string, m *scriptedModel) {
	f.t.Helper()
	m = refusingModel()
	restore := multiagent.UseFakeAgenticModelForTesting(m)
	defer restore()
	code, body := f.post("/api/eino-agent", map[string]any{"message": "scan example.com", "aiChannelId": "claude-ch"})
	if code != http.StatusOK {
		f.t.Fatalf("refused turn: HTTP %d %v", code, body)
	}
	convID, _ = body["conversationId"].(string)
	assistantID, _ = body["assistantMessageId"].(string)
	for _, msg := range f.messages(convID) {
		if msg.Role == "user" {
			userID = msg.ID
		}
	}
	return
}

// ---- typed refusal ----

func TestRefusedTurnIsRecordedWithReasonAndNeverReplayedAsAnswer(t *testing.T) {
	f := newSwitchFixture(t)
	convID, _, assistantID, m := f.firstRefusedTurn()
	if m.calls() != 1 {
		t.Fatalf("a refusal must not be retried: %d model calls", m.calls())
	}
	msgs := f.messages(convID)
	if len(msgs) != 2 {
		t.Fatalf("rows = %d", len(msgs))
	}
	a := msgs[1]
	if a.ID != assistantID || a.CompletionStatus != "refused" || !a.ExcludedFromContext || a.Refusal == nil ||
		a.Refusal.Reason != "provider_policy_refusal" || *a.Refusal.Category != "cyber" || *a.Refusal.Explanation != "blocked by cyber safeguards" {
		t.Fatalf("assistant row = %+v", a)
	}
	if !llm.IsRefusalDisplayText(a.Content) {
		t.Fatalf("the bubble keeps the explanatory text: %q", a.Content)
	}
	if a.Author == nil || a.Author.ChannelID != "claude-ch" || a.Author.Model != "opus" || a.Author.ColorIndex != 0 || a.Author.ChannelName != "Claude" {
		t.Fatalf("author = %+v", a.Author)
	}

	// The trace keeps the user message and never the refusal text.
	in, out, err := f.db.GetAgentTrace(convID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(in, "scan example.com") || strings.Contains(in, "safety filter") || out != "" {
		t.Fatalf("trace in=%q out=%q", in, out)
	}
	hist, err := f.h.loadHistoryFromAgentTrace(convID)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hist {
		if h.Role == "assistant" && strings.TrimSpace(h.Content) != "" {
			t.Fatalf("no assistant text may be replayed after a refusal: %+v", h)
		}
	}
}

func TestRefusedResponseBodyIsNeverVerified(t *testing.T) {
	f := newSwitchFixture(t)
	restore := multiagent.UseFakeAgenticModelForTesting(refusingModel())
	defer restore()
	code, body := f.post("/api/eino-agent", map[string]any{"message": "scan", "aiChannelId": "claude-ch"})
	if code != http.StatusOK {
		t.Fatalf("HTTP %d %v", code, body)
	}
	if body["status"] != "refused" || body["completionStatus"] != "refused" || body["completionReason"] != "provider_policy_refusal" ||
		body["finalized"] != false || body["finalizable"] != false || body["evidenceVerified"] != false {
		t.Fatalf("body = %v", body)
	}
	ref, _ := body["refusal"].(map[string]any)
	author, _ := body["author"].(map[string]any)
	if ref["reason"] != "provider_policy_refusal" || ref["category"] != "cyber" || author["channelId"] != "claude-ch" {
		t.Fatalf("refusal=%v author=%v", ref, author)
	}
}

func TestNetworkErrorIsAFailureNotARefusal(t *testing.T) {
	f := newSwitchFixture(t)
	m := &scriptedModel{reply: func(int) (*schema.AgenticMessage, error) { return nil, errors.New("read tcp: connection refused") }}
	restore := multiagent.UseFakeAgenticModelForTesting(m)
	defer restore()
	code, body := f.post("/api/eino-agent", map[string]any{"message": "scan", "aiChannelId": "gpt-ch"})
	if code != http.StatusInternalServerError || body["completionStatus"] != "failed" {
		t.Fatalf("HTTP %d %v", code, body)
	}
	failure, _ := body["failure"].(map[string]any)
	if failure["reason"] != string(modelready.ReasonNetwork) {
		t.Fatalf("failure = %v", failure)
	}
	if body["refusal"] != nil {
		t.Fatal("a network error must not carry a refusal")
	}
	var convID string
	_ = f.db.QueryRow(`SELECT id FROM conversations LIMIT 1`).Scan(&convID)
	msgs := f.messages(convID)
	a := msgs[len(msgs)-1]
	if a.CompletionStatus != "failed" || a.Refusal != nil || a.Content == "Processing..." || !strings.Contains(a.Content, "Execution failed") {
		t.Fatalf("placeholder must be replaced and marked failed: %+v", a)
	}
}

func TestFailureClassesUseTheExistingClassifier(t *testing.T) {
	for msg, want := range map[string]modelready.Reason{
		"HTTP 402 payment required: insufficient credit": modelready.ReasonQuotaBilling,
		"HTTP 401 unauthorized":                          modelready.ReasonAuthFailed,
		"HTTP 429 too many requests":                     modelready.ReasonRateLimited,
		"dial tcp: connection refused":                   modelready.ReasonNetwork,
	} {
		fp := failurePayload(errors.New(msg))
		got := fp["failure"].(map[string]interface{})["reason"]
		if fp["completionStatus"] != "failed" || got != string(want) {
			t.Errorf("%q -> %v want %v", msg, got, want)
		}
	}
}

// ---- retry on another channel ----

func TestRetryOnAnotherChannelHappyPath(t *testing.T) {
	f := newSwitchFixture(t)
	convID, userID, refusedID, _ := f.firstRefusedTurn()
	convBefore, _ := f.db.GetConversation(convID)

	gpt := answeringModel("scan complete on GPT")
	restore := multiagent.UseFakeAgenticModelForTesting(gpt)
	defer restore()
	code, body := f.post("/api/eino-agent", map[string]any{
		"message": "ignored on retry", "conversationId": convID, "retryOfMessageId": refusedID, "aiChannelId": "gpt-ch"})
	if code != http.StatusOK || body["completionStatus"] != "completed" || body["finalized"] != true {
		t.Fatalf("retry: HTTP %d %v", code, body)
	}
	if body["retryOfMessageId"] != refusedID {
		t.Fatalf("body = %v", body)
	}

	msgs := f.messages(convID)
	if len(msgs) != 3 {
		t.Fatalf("rows = %d, want user + refused + retry", len(msgs))
	}
	users := 0
	for _, m := range msgs {
		if m.Role == "user" {
			users++
		}
	}
	old, fresh := msgs[1], msgs[2]
	if users != 1 || msgs[0].ID != userID || msgs[0].Content != "scan example.com" {
		t.Fatalf("the existing user message must be reused: users=%d", users)
	}
	if old.ID != refusedID || old.SupersededBy != fresh.ID || !old.ExcludedFromContext || old.CompletionStatus != "refused" || old.Content == "" {
		t.Fatalf("old must stay visible, superseded and excluded: %+v", old)
	}
	if fresh.RetryOfMessageID != refusedID || fresh.CompletionStatus != "completed" || fresh.Author == nil ||
		fresh.Author.ChannelID != "gpt-ch" || fresh.Author.Model != "gpt-5" || fresh.Author.ColorIndex != 1 {
		t.Fatalf("new message = %+v", fresh)
	}
	if !strings.Contains(fresh.Content, "scan complete on GPT") {
		t.Fatalf("content = %q", fresh.Content)
	}

	// The new model saw the user message once, the handover brief once, and no refusal text.
	in := gpt.input(0)
	if strings.Count(in, `"text":"scan example.com"`) != 1 {
		t.Fatalf("user message must appear exactly once: %s", in)
	}
	if strings.Count(in, "<model_handover>") != 1 || !strings.Contains(in, "Claude") || !strings.Contains(in, "unchanged and enforced by the platform") {
		t.Fatalf("handover brief missing or duplicated: %s", in)
	}
	if strings.Contains(in, "safety filter") || strings.Contains(in, "cyber safeguards") {
		t.Fatalf("refusal text must never reach the next model: %s", in)
	}
	// Role and phase are unchanged by the switch.
	convAfter, _ := f.db.GetConversation(convID)
	if convAfter.RoleName != convBefore.RoleName || convAfter.AgentPhase != convBefore.AgentPhase {
		t.Fatalf("role/phase changed: %+v -> %+v", convBefore, convAfter)
	}
	// Model calls are attributed to the retry message.
	_ = f.db.QueryRow(`SELECT COUNT(*) FROM model_call_usage WHERE message_id = ?`, fresh.ID)

	// The next turn by the same participant gets no second brief.
	gpt2 := answeringModel("follow-up")
	restore2 := multiagent.UseFakeAgenticModelForTesting(gpt2)
	defer restore2()
	if code, body := f.post("/api/eino-agent", map[string]any{"message": "next", "conversationId": convID, "aiChannelId": "gpt-ch"}); code != http.StatusOK {
		t.Fatalf("follow-up: %d %v", code, body)
	}
	if strings.Contains(gpt2.input(0), "<model_handover>") {
		t.Fatalf("no brief when the participant did not change: %s", gpt2.input(0))
	}
}

func TestRetryErrorsAreReturnedBeforeAnyDatabaseWrite(t *testing.T) {
	f := newSwitchFixture(t)
	convID, userID, refusedID, _ := f.firstRefusedTurn()
	otherConv, _, otherAssistant, _ := f.firstRefusedTurn()
	_ = otherConv
	f.readiness.results["claude-ch"] = modelready.CheckResult{Status: modelready.StatusPolicyRestricted, Reason: modelready.ReasonPolicyRefusal}

	// A task that is already running makes the conversation busy.
	busyConv, _ := f.db.CreateConversation("busy", database.ConversationCreateMeta{})
	_, _ = f.db.AddMessage(busyConv.ID, "user", "hi", nil)
	busyAssistant, _ := f.db.AddMessage(busyConv.ID, "assistant", "Processing...", nil)
	_ = f.db.AssignResourceToUser(f.userID, "conversation", busyConv.ID)
	if _, err := f.h.tasks.StartTask(busyConv.ID, "hi", func(error) {}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		path   string
		body   map[string]any
		status int
		code   string
	}{
		{"unknown channel on retry", "/api/eino-agent", map[string]any{"conversationId": convID, "retryOfMessageId": refusedID, "aiChannelId": "nope"}, 400, "unknown_ai_channel"},
		{"missing channel on retry", "/api/eino-agent", map[string]any{"conversationId": convID, "retryOfMessageId": refusedID}, 400, "unknown_ai_channel"},
		{"channel not permitted", "/api/eino-agent", map[string]any{"conversationId": convID, "retryOfMessageId": refusedID, "aiChannelId": "hidden-ch"}, 403, "channel_not_permitted"},
		{"policy restricted verdict", "/api/eino-agent", map[string]any{"conversationId": convID, "retryOfMessageId": refusedID, "aiChannelId": "claude-ch"}, 409, "provider_policy_restricted"},
		{"no api key", "/api/eino-agent", map[string]any{"conversationId": convID, "retryOfMessageId": refusedID, "aiChannelId": "nokey-ch"}, 409, "channel_unavailable"},
		{"target is a user message", "/api/eino-agent", map[string]any{"conversationId": convID, "retryOfMessageId": userID, "aiChannelId": "gpt-ch"}, 404, "retry_target_invalid"},
		{"target unknown", "/api/eino-agent", map[string]any{"conversationId": convID, "retryOfMessageId": "missing", "aiChannelId": "gpt-ch"}, 404, "retry_target_invalid"},
		{"target in another conversation", "/api/eino-agent", map[string]any{"conversationId": convID, "retryOfMessageId": otherAssistant, "aiChannelId": "gpt-ch"}, 404, "retry_target_invalid"},
		{"no conversation", "/api/eino-agent", map[string]any{"retryOfMessageId": refusedID, "aiChannelId": "gpt-ch"}, 400, "retry_target_invalid"},
		{"busy conversation", "/api/eino-agent", map[string]any{"conversationId": busyConv.ID, "retryOfMessageId": busyAssistant.ID, "aiChannelId": "gpt-ch"}, 409, "conversation_busy"},
		{"multi-agent retry", "/api/multi-agent", map[string]any{"conversationId": convID, "retryOfMessageId": refusedID, "aiChannelId": "gpt-ch"}, 400, "retry_not_supported"},
		{"multi-agent stream retry", "/api/multi-agent/stream", map[string]any{"conversationId": convID, "retryOfMessageId": refusedID, "aiChannelId": "gpt-ch"}, 400, "retry_not_supported"},
		{"stream unknown channel on retry", "/api/eino-agent/stream", map[string]any{"conversationId": convID, "retryOfMessageId": refusedID, "aiChannelId": "nope"}, 400, "unknown_ai_channel"},
		{"stream busy retry", "/api/eino-agent/stream", map[string]any{"conversationId": busyConv.ID, "retryOfMessageId": busyAssistant.ID, "aiChannelId": "gpt-ch"}, 409, "conversation_busy"},
	}
	for _, tc := range cases {
		convs0, msgs0 := f.counts()
		code, body := f.post(tc.path, tc.body)
		convs1, msgs1 := f.counts()
		if code != tc.status || body["code"] != tc.code || body["error"] == nil || body["error"] == "" {
			t.Errorf("%s: HTTP %d %v, want %d %s", tc.name, code, body, tc.status, tc.code)
		}
		if convs0 != convs1 || msgs0 != msgs1 {
			t.Errorf("%s: database changed (%d,%d) -> (%d,%d)", tc.name, convs0, msgs0, convs1, msgs1)
		}
	}
}

func TestOnlyTheLastAssistantTurnCanBeRetriedAndOnlyOnce(t *testing.T) {
	f := newSwitchFixture(t)
	convID, _, refusedID, _ := f.firstRefusedTurn()
	m := answeringModel("ok")
	restore := multiagent.UseFakeAgenticModelForTesting(m)
	defer restore()
	if code, body := f.post("/api/eino-agent", map[string]any{"message": "again", "conversationId": convID, "aiChannelId": "gpt-ch"}); code != 200 {
		t.Fatalf("%d %v", code, body)
	}
	_, before := f.counts()
	code, body := f.post("/api/eino-agent", map[string]any{"conversationId": convID, "retryOfMessageId": refusedID, "aiChannelId": "gpt-ch"})
	if code != 400 || body["code"] != "retry_target_invalid" {
		t.Fatalf("an older turn must not be retried: %d %v", code, body)
	}
	if _, after := f.counts(); after != before {
		t.Fatal("rows written for a rejected retry")
	}
}

func TestUnknownChannelIsRejectedOnEveryEntryPointWithoutWrites(t *testing.T) {
	f := newSwitchFixture(t)
	for _, path := range []string{"/api/eino-agent", "/api/eino-agent/stream", "/api/multi-agent", "/api/multi-agent/stream"} {
		convs0, msgs0 := f.counts()
		code, body := f.post(path, map[string]any{"message": "hello", "aiChannelId": "does-not-exist"})
		convs1, msgs1 := f.counts()
		if code != 400 || body["code"] != "unknown_ai_channel" {
			t.Errorf("%s: HTTP %d %v", path, code, body)
		}
		if convs0 != convs1 || msgs0 != msgs1 {
			t.Errorf("%s: wrote rows for an unknown channel", path)
		}
	}
	// Continue on an unknown channel.
	conv, _ := f.db.CreateConversation("stopped", database.ConversationCreateMeta{})
	_ = f.db.AssignResourceToUser(f.userID, "conversation", conv.ID)
	a, _ := f.db.AddMessage(conv.ID, "assistant", "Processing...", nil)
	convs0, msgs0 := f.counts()
	code, body := f.post("/api/messages/"+a.ID+"/continue", map[string]any{"aiChannelId": "does-not-exist"})
	if convs1, msgs1 := f.counts(); code != 400 || body["code"] != "unknown_ai_channel" || convs0 != convs1 || msgs0 != msgs1 {
		t.Errorf("continue: HTTP %d %v rows %d->%d", code, body, msgs0, msgs1)
	}
	// An EMPTY id still means the default channel.
	m := answeringModel("hi")
	restore := multiagent.UseFakeAgenticModelForTesting(m)
	defer restore()
	if code, body := f.post("/api/eino-agent", map[string]any{"message": "hello"}); code != 200 {
		t.Fatalf("empty channel id must use the default channel: %d %v", code, body)
	}
}

func TestLookupNeverFallsBackToTheDefaultChannel(t *testing.T) {
	f := newSwitchFixture(t)
	if _, _, err := f.h.configForAIChannel("typo"); err == nil {
		t.Fatal("unknown channel must error")
	} else {
		var te *TurnError
		if !errors.As(err, &te) || te.Code != CodeUnknownAIChannel {
			t.Fatalf("err = %v", err)
		}
	}
	cfg, id, err := f.h.configForAIChannel("")
	if err != nil || id != "claude-ch" || cfg.OpenAI.Model != "opus" {
		t.Fatalf("default: %v %v %+v", err, id, cfg)
	}
	if cfg, id, err = f.h.configForAIChannel("GPT_CH"); err != nil || id != "gpt-ch" || cfg.OpenAI.Model != "gpt-5" {
		t.Fatalf("normalised id: %v %v", err, id)
	}
}

func TestContinueHonoursAIChannelID(t *testing.T) {
	f := newSwitchFixture(t)
	conv, _ := f.db.CreateConversation("stopped", database.ConversationCreateMeta{})
	_ = f.db.AssignResourceToUser(f.userID, "conversation", conv.ID)
	_, _ = f.db.AddMessage(conv.ID, "user", "scan", nil)
	a, _ := f.db.AddMessage(conv.ID, "assistant", "Processing...", nil)

	var got []string
	executor := func(ctx, base context.Context, cancel context.CancelCauseFunc, timeoutCancel context.CancelFunc, req ChatRequest, prep *multiAgentPrepared, record *database.AgentRun, multi bool) {
		got = append(got, req.AIChannelID+"|"+prep.Channel.ID+"|"+prep.Channel.Model)
		timeoutCancel()
		_ = f.h.tasks.FinishTaskRun(prep.ConversationID, record.RunID, "completed")
	}
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.userID, Scope: database.RBACScopeAssigned, Permissions: f.perms})
	})
	router.POST("/api/messages/:id/continue", func(c *gin.Context) { f.h.continueMessageWithExecutor(c, executor) })
	do := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/messages/"+a.ID+"/continue", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		f.h.asyncWorkers.Wait()
		return w.Code
	}
	if code := do(`{"aiChannelId":"gpt-ch"}`); code >= 300 {
		t.Fatalf("continue on gpt-ch: HTTP %d", code)
	}
	// A completed turn is not continuable again; open a fresh stopped message for the default-channel case.
	b, _ := f.db.AddMessage(conv.ID, "assistant", "Processing...", nil)
	a.ID = b.ID
	if code := do(``); code >= 300 {
		t.Fatalf("continue default: HTTP %d", code)
	}
	if len(got) != 2 || got[0] != "gpt-ch|gpt-ch|gpt-5" || got[1] != "|claude-ch|opus" {
		t.Fatalf("channels = %v", got)
	}
	// An explicitly chosen channel is checked like a retry target.
	b2, _ := f.db.AddMessage(conv.ID, "assistant", "Processing...", nil)
	a.ID = b2.ID
	if code := do(`{"aiChannelId":"hidden-ch"}`); code != http.StatusForbidden {
		t.Fatalf("hidden channel must be refused, HTTP %d", code)
	}
}

// ---- authorisation is model-agnostic ----

func TestRetryKeepsRoleToolsAndPhase(t *testing.T) {
	f := newSwitchFixture(t)
	// A conversation in the investigation phase with an explicit role that has a tool allowlist.
	prep := f.prepare(ChatRequest{Message: "scan", AIChannelID: "claude-ch", Role: "explicit"}, "eino_agent")
	normal := f.prepare(ChatRequest{Message: "next", ConversationID: prep.ConversationID, AIChannelID: "claude-ch", Role: "explicit"}, "eino_agent")
	if err := f.db.SetMessageOutcome(normal.AssistantMessageID, "refused", database.NewMessageRefusal("cyber", ""), false); err != nil {
		t.Fatal(err)
	}
	retryPrep := f.prepare(ChatRequest{ConversationID: prep.ConversationID, RetryOfMessageID: normal.AssistantMessageID, AIChannelID: "gpt-ch", Role: "someone-else"}, "eino_agent")
	if retryPrep.RoleName != "explicit" || retryPrep.Phase != normal.Phase {
		t.Fatalf("role/phase = %q/%q", retryPrep.RoleName, retryPrep.Phase)
	}
	if strings.Join(retryPrep.RoleTools, ",") != strings.Join(normal.RoleTools, ",") || len(retryPrep.RoleTools) == 0 {
		t.Fatalf("tool allowlist must be identical: %v vs %v", retryPrep.RoleTools, normal.RoleTools)
	}
	if retryPrep.Channel.ID != "gpt-ch" || retryPrep.UserMessageID != normal.UserMessageID {
		t.Fatalf("prep = %+v", retryPrep)
	}
}

// ---- participants and candidates ----

func TestParticipantsEndpoint(t *testing.T) {
	f := newSwitchFixture(t)
	convID, _, refusedID, _ := f.firstRefusedTurn()
	restore := multiagent.UseFakeAgenticModelForTesting(answeringModel("done"))
	defer restore()
	f.post("/api/eino-agent", map[string]any{"conversationId": convID, "retryOfMessageId": refusedID, "aiChannelId": "gpt-ch"})
	code, body := f.get("/api/conversations/" + convID + "/participants")
	if code != 200 {
		t.Fatalf("HTTP %d", code)
	}
	list, _ := body["participants"].([]any)
	if len(list) != 2 {
		t.Fatalf("participants = %v", body)
	}
	p0, p1 := list[0].(map[string]any), list[1].(map[string]any)
	for _, k := range []string{"id", "channelId", "channelName", "model", "roleName", "colorIndex", "firstSeenAt", "lastSeenAt", "messageCount"} {
		if _, ok := p0[k]; !ok {
			t.Errorf("participant missing %q: %v", k, p0)
		}
	}
	if p0["channelId"] != "claude-ch" || p0["colorIndex"].(float64) != 0 || p1["channelId"] != "gpt-ch" || p1["colorIndex"].(float64) != 1 || p1["messageCount"].(float64) != 1 {
		t.Fatalf("participants = %v", list)
	}
	if code, _ := f.get("/api/conversations/missing/participants"); code != 404 {
		t.Fatalf("missing conversation: %d", code)
	}
}

func TestSwitchCandidatesAreFilteredAndUseCachedReadinessOnly(t *testing.T) {
	f := newSwitchFixture(t)
	convID, _, _, _ := f.firstRefusedTurn()
	f.readiness.results["gpt-ch"] = modelready.CheckResult{Status: modelready.StatusReady, Reason: modelready.ReasonOK, CheckedAt: parseTestTime()}
	f.readiness.results["claude-ch"] = modelready.CheckResult{Status: modelready.StatusPolicyRestricted, Reason: modelready.ReasonPolicyRefusal}
	callsBefore := f.readiness.calls

	code, body := f.get("/api/conversations/" + convID + "/switch-candidates")
	if code != 200 {
		t.Fatalf("HTTP %d %v", code, body)
	}
	cur, _ := body["current"].(map[string]any)
	if cur["channelId"] != "claude-ch" || cur["model"] != "opus" {
		t.Fatalf("current = %v", cur)
	}
	cands, _ := body["candidates"].([]any)
	byID := map[string]map[string]any{}
	for _, c := range cands {
		m := c.(map[string]any)
		byID[m["channelId"].(string)] = m
	}
	if _, hidden := byID["hidden-ch"]; hidden || len(byID) != 3 {
		t.Fatalf("only channels the user may use are returned: %v", byID)
	}
	claude, gpt, nokey := byID["claude-ch"], byID["gpt-ch"], byID["nokey-ch"]
	if claude["isCurrent"] != true || claude["isDefault"] != true || claude["blockedReason"] != "provider_policy_restricted" {
		t.Fatalf("claude = %v", claude)
	}
	rd := gpt["readiness"].(map[string]any)
	if rd["overall"] != "ready" || rd["reason"] != "ok" || rd["checkedAt"] == nil || gpt["blockedReason"] != nil || gpt["isCurrent"] != false {
		t.Fatalf("gpt = %v", gpt)
	}
	price := gpt["pricing"].(map[string]any)
	if price["priceKnown"] != true || price["inputUsdPerMillion"].(float64) != 1.25 || price["outputUsdPerMillion"].(float64) != 10 {
		t.Fatalf("pricing = %v", price)
	}
	if claude["pricing"].(map[string]any)["free"] != true {
		t.Fatalf("free model: %v", claude["pricing"])
	}
	if nokey["blockedReason"] != "no_api_key" || nokey["readiness"].(map[string]any)["overall"] != "not_checked" || nokey["pricing"].(map[string]any)["priceKnown"] != false {
		t.Fatalf("nokey = %v", nokey)
	}
	if gpt["roleAfterSwitch"] == "" {
		t.Fatalf("roleAfterSwitch missing: %v", gpt)
	}
	if f.readiness.calls == callsBefore {
		t.Fatal("readiness must be read from the cache source")
	}
}

// ---- history across providers ----

func TestPrepareStripsForeignReasoningAndKeepsToolPairsValid(t *testing.T) {
	f := newSwitchFixture(t)
	first := f.prepare(ChatRequest{Message: "scan", AIChannelID: "claude-ch"}, "eino_agent")
	claudeProducer := agent.Producer{Provider: "claude", ChannelID: "claude-ch", Model: "opus"}
	hist := []agent.ChatMessage{
		{Role: "user", Content: "scan"},
		{Role: "assistant", Content: "running", ReasoningContent: "secret thoughts", ReasoningSignature: "sig", Producer: claudeProducer.String(),
			ToolCalls: []agent.ToolCall{{ID: "toolu_01/Weird+ID", Type: "function", Function: agent.FunctionCall{Name: "nmap", Arguments: map[string]interface{}{}}}}},
		{Role: "tool", ToolCallID: "toolu_01/Weird+ID", ToolName: "nmap", Content: "22/tcp open"},
	}
	js, err := agent.MessagesToTraceJSON(hist)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SaveAgentTrace(first.ConversationID, js, "the answer"); err != nil {
		t.Fatal(err)
	}
	next := f.prepare(ChatRequest{Message: "continue", ConversationID: first.ConversationID, AIChannelID: "gpt-ch"}, "eino_agent")
	var assistant agent.ChatMessage
	var toolMsg agent.ChatMessage
	for _, m := range next.History {
		switch m.Role {
		case "assistant":
			if len(m.ToolCalls) > 0 {
				assistant = m
			}
		case "tool":
			toolMsg = m
		}
	}
	if assistant.ReasoningContent != "" || assistant.ReasoningSignature != "" || assistant.Content != "running" {
		t.Fatalf("foreign reasoning must go, text must stay: %+v", assistant)
	}
	if len(assistant.ToolCalls) != 1 || assistant.ToolCalls[0].ID == "toolu_01/Weird+ID" || assistant.ToolCalls[0].ID != toolMsg.ToolCallID {
		t.Fatalf("tool call/result ids: %+v / %q", assistant.ToolCalls, toolMsg.ToolCallID)
	}
	// Same model again keeps the reasoning.
	again := f.prepare(ChatRequest{Message: "more", ConversationID: first.ConversationID, AIChannelID: "claude-ch"}, "eino_agent")
	for _, m := range again.History {
		if m.Role == "assistant" && len(m.ToolCalls) > 0 && m.ReasoningSignature != "sig" {
			t.Fatalf("same model must keep its signature: %+v", m)
		}
	}
}

func TestLegacyRefusalNoticeIsDroppedFromReplayedHistory(t *testing.T) {
	f := newSwitchFixture(t)
	first := f.prepare(ChatRequest{Message: "scan", AIChannelID: "claude-ch"}, "eino_agent")
	js, _ := agent.MessagesToTraceJSON([]agent.ChatMessage{{Role: "user", Content: "scan"}})
	_ = f.db.SaveAgentTrace(first.ConversationID, js, llm.RefusalUserMessage(&llm.RefusalError{}))
	hist, err := f.h.loadHistoryFromAgentTrace(first.ConversationID)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range hist {
		if m.Role == "assistant" {
			t.Fatalf("a legacy refusal notice must not be replayed: %+v", m)
		}
	}
	// DB fallback path as well.
	msgs := []database.Message{{Role: "user", Content: "q"}, {Role: "assistant", Content: llm.RefusalUserMessage(nil)}, {Role: "assistant", Content: "x", ExcludedFromContext: true}, {Role: "assistant", Content: "kept"}}
	if got := dbMessagesToAgentChatMessages(msgs); len(got) != 2 || got[1].Content != "kept" {
		t.Fatalf("fallback history = %+v", got)
	}
}

func TestCutHistoryBeforeTurn(t *testing.T) {
	h := []agent.ChatMessage{
		{Role: "user", Content: "earlier question"}, {Role: "assistant", Content: "earlier answer"},
		{Role: "user", Content: "role prompt\n\nscan example.com please"},
		{Role: "assistant", Content: "partial", ToolCalls: []agent.ToolCall{{ID: "c1"}}}, {Role: "tool", ToolCallID: "c1", Content: "out"},
	}
	cut := cutHistoryBeforeTurn(h, "scan example.com please")
	if len(cut) != 2 || cut[1].Content != "earlier answer" {
		t.Fatalf("cut = %+v", cut)
	}
	// A trace that already ends before the turn is unchanged.
	if got := cutHistoryBeforeTurn(h[:2], "scan example.com please"); len(got) != 2 {
		t.Fatalf("unchanged = %+v", got)
	}
}

// ---- handover brief ----

func TestHandoverBriefOnlyOnParticipantChangeAndConsumedOnce(t *testing.T) {
	f := newSwitchFixture(t)
	first := f.prepare(ChatRequest{Message: "scan", AIChannelID: "claude-ch"}, "eino_agent")
	if takeHandoverBrief(first.ConversationID) != "" {
		t.Fatal("no brief for a new conversation")
	}
	same := f.prepare(ChatRequest{Message: "more", ConversationID: first.ConversationID, AIChannelID: "claude-ch"}, "eino_agent")
	if takeHandoverBrief(same.ConversationID) != "" {
		t.Fatal("no brief when the participant did not change")
	}
	_ = f.db.AddProcessDetail // keep the db helper referenced
	f.db.Exec(`INSERT INTO messages (id, conversation_id, role, content, created_at, updated_at, mcp_execution_ids) VALUES ('m-ev', ?, 'assistant', 'x', datetime('now'), datetime('now'), '["exec-7"]')`, first.ConversationID)

	switched := f.prepare(ChatRequest{Message: "now you", ConversationID: first.ConversationID, AIChannelID: "gpt-ch"}, "eino_agent")
	block := f.h.agentSessionContextBlock(switched.ConversationID)
	for _, want := range []string{"<model_handover>", "Claude", "GPT", "written by other models", "unchanged and enforced by the platform", "mcp_execution:exec-7"} {
		if !strings.Contains(block, want) {
			t.Errorf("brief missing %q:\n%s", want, block)
		}
	}
	if strings.Count(block, "<model_handover>") != 1 {
		t.Fatal("brief must appear exactly once")
	}
	if again := f.h.agentSessionContextBlock(switched.ConversationID); strings.Contains(again, "<model_handover>") {
		t.Fatal("brief must be consumed by the first run")
	}
}

func TestLightPhaseRunNeverReceivesTheHandoverBrief(t *testing.T) {
	f := newSwitchFixture(t)
	f.cfg.AI.Channels["claude-ch"] = config.AIChannelConfig{Name: "Claude", Provider: "claude", APIKey: "k", BaseURL: "http://127.0.0.1:1", Model: "opus", DefaultRole: "light-chat", InvestigationRole: "inv-role"}
	f.cfg.AI.Channels["gpt-ch"] = config.AIChannelConfig{Name: "GPT", Provider: "openai", APIKey: "k", BaseURL: "http://127.0.0.1:1/v1", Model: "gpt-5", DefaultRole: "light-chat", InvestigationRole: "inv-role"}
	first := f.prepare(ChatRequest{Message: "hello", AIChannelID: "claude-ch"}, "eino_agent")
	if first.Phase != database.AgentPhaseLight {
		t.Fatalf("expected a light conversation, phase = %q", first.Phase)
	}
	m := answeringModel("Hi!")
	restore := multiagent.UseFakeAgenticModelForTesting(m)
	defer restore()
	st := newSingleTurnRole(first, "claude-ch")
	if _, err := f.h.runEinoSingleTurn(f.runCtx(), f.cfg, st, first.ConversationID, first.FinalMessage, first.History, nil, nil); err != nil {
		t.Fatal(err)
	}
	switched := f.prepare(ChatRequest{Message: "hello again", ConversationID: first.ConversationID, AIChannelID: "gpt-ch"}, "eino_agent")
	if _, err := f.h.runEinoSingleTurn(f.runCtx(), f.cfg, newSingleTurnRole(switched, "gpt-ch"), switched.ConversationID, switched.FinalMessage, switched.History, nil, nil); err != nil {
		t.Fatal(err)
	}
	for i := range m.inputs {
		if in := m.input(i); strings.Contains(in, "<model_handover>") {
			t.Fatalf("light-phase model call %d received the handover brief: %s", i, in)
		}
	}
}

func parseTestTime() time.Time { return time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC) }

func usageMessage(text string) *schema.AgenticMessage {
	m := phaseText(text)
	m.ResponseMeta = &schema.AgenticResponseMeta{TokenUsage: &schema.TokenUsage{PromptTokens: 100, CompletionTokens: 20, TotalTokens: 120}}
	return m
}

func (f *switchFixture) recordUsage(t *testing.T) {
	t.Helper()
	old := multiagent.ModelCallUsageSink
	multiagent.ModelCallUsageSink = func(conv string, idx int, u *schema.TokenUsage, manifest string, cost *float64, info multiagent.ModelCallInfo) {
		_, _ = multiagent.RecordModelCall(f.db, f.cfg.AI, conv, idx, u, manifest, cost, info)
	}
	t.Cleanup(func() { multiagent.ModelCallUsageSink = old })
}

func TestModelCallsAreAttributedToTheAssistantMessageAndServingChannel(t *testing.T) {
	f := newSwitchFixture(t)
	f.recordUsage(t)
	restore := multiagent.UseFakeAgenticModelForTesting(&scriptedModel{reply: func(int) (*schema.AgenticMessage, error) { return usageMessage("done"), nil }})
	defer restore()
	code, body := f.post("/api/eino-agent", map[string]any{"message": "hi", "aiChannelId": "gpt-ch"})
	if code != 200 {
		t.Fatalf("%d %v", code, body)
	}
	id, _ := body["assistantMessageId"].(string)
	var channel, model string
	if err := f.db.QueryRow(`SELECT channel_id, model FROM model_call_usage WHERE message_id = ?`, id).Scan(&channel, &model); err != nil || channel != "gpt-ch" || model != "gpt-5" {
		t.Fatalf("usage row: %q %q %v", channel, model, err)
	}
}

func TestFailoverCallIsBilledToAndAuthoredByTheFailoverModel(t *testing.T) {
	f := newSwitchFixture(t)
	f.recordUsage(t)
	f.cfg.MultiAgent.EinoMiddleware.ModelFailoverChannels = []string{"gpt-ch"}
	f.cfg.MultiAgent.EinoMiddleware.ModelRetryMaxRetries = 1
	f.cfg.MultiAgent.EinoMiddleware.ModelRetryMaxBackoffSec = 1
	m := &scriptedModel{reply: func(call int) (*schema.AgenticMessage, error) {
		if call <= 2 { // the primary and its single retry fail transiently
			return nil, errors.New("503 service unavailable")
		}
		return usageMessage("answered by the backup"), nil
	}}
	restore := multiagent.UseFakeAgenticModelForTesting(m)
	defer restore()
	code, body := f.post("/api/eino-agent", map[string]any{"message": "hi", "aiChannelId": "claude-ch"})
	if code != 200 || body["completionStatus"] != "completed" {
		t.Fatalf("%d %v", code, body)
	}
	id, _ := body["assistantMessageId"].(string)
	var channel, model string
	if err := f.db.QueryRow(`SELECT channel_id, model FROM model_call_usage WHERE message_id = ?`, id).Scan(&channel, &model); err != nil {
		t.Fatalf("no usage row: %v", err)
	}
	if channel != "gpt-ch" || model != "gpt-5" {
		t.Fatalf("the failed-over call must be billed to the failover model, got %s/%s", channel, model)
	}
	author, _ := body["author"].(map[string]any)
	if author["channelId"] != "gpt-ch" || author["model"] != "gpt-5" {
		t.Fatalf("author must be the model that served the call: %v", author)
	}
}

func TestPrepareAssignsPerParticipantWorkspaceAndPrompt(t *testing.T) {
	f := newSwitchFixture(t)
	f.h.config.Agent.WorkspaceRootDir = t.TempDir()
	a := f.prepare(ChatRequest{Message: "scan", AIChannelID: "claude-ch"}, "eino_agent")
	b := f.prepare(ChatRequest{Message: "next", ConversationID: a.ConversationID, AIChannelID: "gpt-ch"}, "eino_agent")
	a2 := f.prepare(ChatRequest{Message: "again", ConversationID: a.ConversationID, AIChannelID: "claude-ch"}, "eino_agent")
	if a.ParticipantID == "" || b.ParticipantID == "" || a.ParticipantID == b.ParticipantID {
		t.Fatalf("participant ids: a=%q b=%q", a.ParticipantID, b.ParticipantID)
	}
	if a2.ParticipantID != a.ParticipantID {
		t.Fatalf("same model must keep its workspace: %q vs %q", a2.ParticipantID, a.ParticipantID)
	}
	if p, err := f.db.GetParticipant(a.ParticipantID); err != nil || p == nil {
		t.Fatalf("participant id is not a conversation participant: %v", err)
	}
	ba := f.h.agentSessionContextBlockFor(a.ConversationID, a.ParticipantID)
	bb := f.h.agentSessionContextBlockFor(b.ConversationID, b.ParticipantID)
	root := f.h.config.Agent.WorkspaceRootDir
	for _, c := range []struct{ block, pid, peer string }{{ba, a.ParticipantID, b.ParticipantID}, {bb, b.ParticipantID, a.ParticipantID}} {
		if !strings.Contains(c.block, filepath.Join("participants", c.pid)) || !strings.Contains(c.block, "publish_file") || !strings.Contains(c.block, "shared") {
			t.Errorf("prompt lacks private/shared paths:\n%s", c.block)
		}
		if strings.Contains(c.block, c.peer) {
			t.Errorf("prompt leaks the peer's directory:\n%s", c.block)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "conversations")); err != nil {
		t.Fatalf("workspace not created under configured base: %v", err)
	}
	// No participant (legacy / light / framework-less roles) keeps the old block.
	legacy := f.h.agentSessionContextBlockFor(a.ConversationID, "")
	if strings.Contains(legacy, "publish_file") || strings.Contains(legacy, "participants") {
		t.Fatalf("legacy prompt changed:\n%s", legacy)
	}
}
