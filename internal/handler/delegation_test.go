package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"veritysec/internal/agent"
	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/delegation"
	"veritysec/internal/llm"
	"veritysec/internal/mcp"
	"veritysec/internal/multiagent"
	"veritysec/internal/security"
)

// dualModel plays both the delegator and the delegate (the test seam injects ONE fake model for every run) and tells
// them apart by the delegate system prompt.
type dualModel struct {
	mu             sync.Mutex
	delegatorCalls int
	delegateCalls  int
	delegatorTools [][]string
	delegateTools  [][]string
	delegateInputs []string
	delegatorIn    []string
	toolArgs       func() string
	delegateRefuse bool
}

func (m *dualModel) respond(in []*schema.AgenticMessage, opts []model.Option) (*schema.AgenticMessage, error) {
	b, _ := json.Marshal(in)
	text := string(b)
	var names []string
	for _, t := range model.GetCommonOptions(&model.Options{}, opts...).Tools {
		names = append(names, t.Name)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.Contains(text, "contributing to another participant") {
		m.delegateCalls++
		m.delegateTools = append(m.delegateTools, names)
		m.delegateInputs = append(m.delegateInputs, text)
		if m.delegateRefuse {
			return nil, &llm.RefusalError{Category: "cyber", Explanation: "REFUSAL-TEXT-MUST-NOT-LEAK"}
		}
		return phaseText("DELEGATE-ANALYSIS: realm leaks, basic auth"), nil
	}
	m.delegatorCalls++
	m.delegatorTools = append(m.delegatorTools, names)
	m.delegatorIn = append(m.delegatorIn, text)
	if m.delegatorCalls == 1 {
		return phaseToolCall("delegate_task", m.toolArgs()), nil
	}
	return phaseText("final answer using the claim"), nil
}
func (m *dualModel) Generate(_ context.Context, in []*schema.AgenticMessage, o ...model.Option) (*schema.AgenticMessage, error) {
	return m.respond(in, o)
}
func (m *dualModel) Stream(_ context.Context, in []*schema.AgenticMessage, o ...model.Option) (*schema.StreamReader[*schema.AgenticMessage], error) {
	msg, err := m.respond(in, o)
	if err != nil {
		return nil, err
	}
	return schema.StreamReaderFromArray([]*schema.AgenticMessage{msg}), nil
}

type delegationFx struct {
	*switchFixture
	router *gin.Engine
	m      *dualModel
	execID string
}

func newDelegationFx(t *testing.T) *delegationFx {
	t.Helper()
	sf := newSwitchFixture(t)
	f := &delegationFx{switchFixture: sf, m: &dualModel{}, execID: "exec-auth-1"}
	srv := mcp.NewServer(zap.NewNop())
	srv.SetToolAuthorizer(func(context.Context, string, map[string]interface{}) error { return nil })
	for _, n := range []string{"nmap", "web_fetch", "publish_file", "investigation_check", "link_hypothesis_evidence",
		"environment_context", "environment_activity", "investigation_status", "get_tool_execution", "read_evidence"} {
		srv.RegisterTool(mcp.Tool{Name: n, Description: n, ShortDescription: n, InputSchema: map[string]interface{}{"type": "object"}},
			func(context.Context, map[string]interface{}) (*mcp.ToolResult, error) {
				return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "ok"}}}, nil
			})
	}
	f.h.agent = agent.NewAgent(&f.cfg.OpenAI, &f.cfg.Agent, srv, nil, zap.NewNop(), 6)
	f.h.hitlManager = NewHITLManager(f.db, zap.NewNop())
	delegation.RegisterOn(srv, f.h.DelegationService())
	f.h.DelegationService().EvidenceRoot = t.TempDir()
	f.m.toolArgs = func() string {
		var conv string
		_ = f.db.QueryRow(`SELECT id FROM conversations LIMIT 1`).Scan(&conv)
		env, _ := f.db.ResolveEnvironmentForConversation(conv)
		res, _ := json.Marshal(mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "HTTP/1.1 401 Unauthorized WWW-Authenticate: Basic realm=secret-realm"}}})
		_, _ = f.db.Exec(`INSERT OR IGNORE INTO tool_executions (id, environment_id, tool_name, arguments, status, result, start_time, conversation_id, created_at)
			VALUES (?, ?, 'web_fetch', '{}', 'completed', ?, ?, ?, ?)`, f.execID, env.ID, string(res), time.Now(), conv, time.Now())
		b, _ := json.Marshal(map[string]interface{}{"target": "gpt-ch", "objective": "analyse this authentication response", "evidence_refs": []string{f.execID},
			"max_cost_usd": 500, "execute_tools": true})
		return string(b)
	}
	f.router = gin.New()
	f.router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.userID, Username: "operator1", Scope: database.RBACScopeAll, Permissions: f.perms})
		p := authctx.NewPrincipal(f.userID, "operator1", database.RBACScopeAll, f.perms)
		c.Request = c.Request.WithContext(authctx.WithPrincipal(c.Request.Context(), p))
		c.Next()
	})
	f.router.POST("/api/eino-agent", f.h.EinoSingleAgentLoop)
	f.router.GET("/api/delegations/:id", f.h.GetDelegation)
	f.router.POST("/api/delegations/:id/cancel", f.h.CancelDelegation)
	conv := NewConversationHandler(f.db, f.h.logger)
	f.router.GET("/api/conversations/:id/delegations", conv.GetConversationDelegations)
	return f
}

func (f *delegationFx) call(method, path string, body any) (int, map[string]any) {
	var rd *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	} else {
		rd = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (f *delegationFx) turn() (int, map[string]any) {
	return f.call(http.MethodPost, "/api/eino-agent", map[string]any{"message": "check the login endpoint", "aiChannelId": "claude-ch"})
}

func TestDelegationEndToEndReadOnlyDelegateUnverifiedClaim(t *testing.T) {
	f := newDelegationFx(t)
	f.cfg.Delegation = config.DelegationConfig{Default: "allow"}
	restore := multiagent.UseFakeAgenticModelForTesting(f.m)
	defer restore()
	code, body := f.turn()
	if code != http.StatusOK {
		t.Fatalf("turn: %d %v", code, body)
	}
	convID, _ := body["conversationId"].(string)

	// The delegator is offered delegate_task; the delegate gets exactly the read-only set and nothing else.
	if !contains(f.m.delegatorTools[0], "delegate_task") {
		t.Fatalf("delegator tools = %v", f.m.delegatorTools[0])
	}
	if f.m.delegateCalls != 1 {
		t.Fatalf("delegate calls = %d", f.m.delegateCalls)
	}
	allowed := map[string]bool{}
	for _, n := range delegation.ReadOnlyTools {
		allowed[n] = true
	}
	for _, n := range f.m.delegateTools[0] {
		if !allowed[n] {
			t.Fatalf("delegate was offered %q: %v", n, f.m.delegateTools[0])
		}
	}
	for _, bad := range []string{"delegate_task", "nmap", "web_fetch", "publish_file", "investigation_check", "link_hypothesis_evidence", "write_file", "execute"} {
		if contains(f.m.delegateTools[0], bad) {
			t.Fatalf("delegate must not have %s: %v", bad, f.m.delegateTools[0])
		}
	}
	// Context projection, not history: the delegate sees the objective and the cited evidence, not the user's message.
	in := f.m.delegateInputs[0]
	if !strings.Contains(in, "analyse this authentication response") || !strings.Contains(in, "secret-realm") || strings.Contains(in, "check the login endpoint") {
		t.Fatalf("delegate input: %s", in)
	}
	// The claim reaches the delegator only through the tool result, labelled unverified.
	last := f.m.delegatorIn[len(f.m.delegatorIn)-1]
	if !strings.Contains(last, "DELEGATE-ANALYSIS") || !strings.Contains(last, "unverified") {
		t.Fatalf("delegator second input: %s", last)
	}

	rows, _ := f.db.ListDelegations(convID)
	if len(rows) != 1 || rows[0].Status != database.DelegationCompleted || rows[0].TargetChannelID != "gpt-ch" {
		t.Fatalf("rows = %+v", rows)
	}
	// Model-supplied limits/permissions did not change the effective ones.
	if strings.Contains(string(rows[0].Budget), "500") || strings.Contains(rows[0].ContextJSON, `"execute_tools":true`) {
		t.Fatalf("budget %s / context %s", rows[0].Budget, rows[0].ContextJSON)
	}
	// Stored message: delegate-authored, unverified, excluded from replay.
	for _, m := range f.messages(convID) {
		if m.ID == rows[0].ResultMessageID {
			if m.AuthorType != "delegate" || !m.Unverified || !m.ExcludedFromContext || m.Author == nil || m.Author.ChannelID != "gpt-ch" {
				t.Fatalf("delegate message = %+v", m)
			}
		}
	}
	// REST.
	c, list := f.call(http.MethodGet, "/api/conversations/"+convID+"/delegations", nil)
	if c != 200 || len(list["delegations"].([]any)) != 1 {
		t.Fatalf("list: %d %v", c, list)
	}
	c, one := f.call(http.MethodGet, "/api/delegations/"+rows[0].ID, nil)
	if c != 200 || one["contribution"] == "" || one["context"] == nil || one["usage"] == nil {
		t.Fatalf("get: %d %v", c, one)
	}
	if c, _ := f.call(http.MethodPost, "/api/delegations/"+rows[0].ID+"/cancel", nil); c != http.StatusConflict {
		t.Fatalf("cancelling a finished delegation: %d", c)
	}
	if c, _ := f.call(http.MethodGet, "/api/delegations/nope", nil); c != http.StatusNotFound {
		t.Fatalf("unknown: %d", c)
	}
}

func TestDelegateRefusalIsFailedContributionNotRetriedNorReplayed(t *testing.T) {
	f := newDelegationFx(t)
	f.cfg.Delegation = config.DelegationConfig{Default: "allow"}
	f.m.delegateRefuse = true
	restore := multiagent.UseFakeAgenticModelForTesting(f.m)
	defer restore()
	code, body := f.turn()
	if code != http.StatusOK {
		t.Fatalf("turn: %d %v", code, body)
	}
	convID, _ := body["conversationId"].(string)
	if f.m.delegateCalls != 1 {
		t.Fatalf("a refusal must not be retried: %d delegate calls", f.m.delegateCalls)
	}
	rows, _ := f.db.ListDelegations(convID)
	if len(rows) != 1 || rows[0].Status != database.DelegationRefused || rows[0].DenialCode != delegation.CodeProviderRefusal {
		t.Fatalf("rows = %+v", rows)
	}
	last := f.m.delegatorIn[len(f.m.delegatorIn)-1]
	if !strings.Contains(last, "provider_refusal") || strings.Contains(last, "REFUSAL-TEXT-MUST-NOT-LEAK") {
		t.Fatalf("delegator must see the failed contribution, never the refusal text: %s", last)
	}
	// The delegator's own turn is not marked refused.
	for _, m := range f.messages(convID) {
		if m.Role == "assistant" && m.AuthorType == "" && m.CompletionStatus == "refused" {
			t.Fatalf("delegator turn wrongly refused: %+v", m)
		}
	}
}

func TestCrossProviderDelegationAsksHumanThroughHITL(t *testing.T) {
	f := newDelegationFx(t) // default policy: ask
	restore := multiagent.UseFakeAgenticModelForTesting(f.m)
	defer restore()
	done := make(chan int, 1)
	go func() { c, _ := f.turn(); done <- c }()

	var interruptID string
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) && interruptID == "" {
		_ = f.db.QueryRow(`SELECT id FROM hitl_interrupts WHERE status = 'pending' AND tool_name = 'delegate_task'`).Scan(&interruptID)
		time.Sleep(50 * time.Millisecond)
	}
	if interruptID == "" {
		t.Fatal("no approval was requested for a cross-provider delegation")
	}
	if f.m.delegateCalls != 0 {
		t.Fatal("the delegate must not run before approval")
	}
	var convID string
	_ = f.db.QueryRow(`SELECT id FROM conversations LIMIT 1`).Scan(&convID)
	if cfg, err := f.h.hitlManager.LoadConversationConfig(convID); err == nil && cfg.Enabled {
		t.Fatal("a delegation approval must not switch HITL on for ordinary tool calls")
	}
	rows, _ := f.db.ListDelegations(convID)
	if len(rows) != 1 || rows[0].Status != database.DelegationPendingApproval || rows[0].ApprovalID != interruptID {
		t.Fatalf("rows = %+v", rows)
	}
	if err := f.h.hitlManager.ResolveInterrupt(interruptID, "approve", "", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case c := <-done:
		if c != http.StatusOK {
			t.Fatalf("turn = %d", c)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("turn did not finish after approval")
	}
	rows, _ = f.db.ListDelegations(convID)
	if rows[0].Status != database.DelegationCompleted || f.m.delegateCalls != 1 {
		t.Fatalf("after approval: %s calls=%d", rows[0].Status, f.m.delegateCalls)
	}
}

func TestDelegationRejectedByUserNeverRunsDelegate(t *testing.T) {
	f := newDelegationFx(t)
	restore := multiagent.UseFakeAgenticModelForTesting(f.m)
	defer restore()
	done := make(chan struct{}, 1)
	go func() { f.turn(); done <- struct{}{} }()
	var id string
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end) && id == ""; time.Sleep(50 * time.Millisecond) {
		_ = f.db.QueryRow(`SELECT id FROM hitl_interrupts WHERE status = 'pending' AND tool_name = 'delegate_task'`).Scan(&id)
	}
	if id == "" {
		t.Fatal("no approval requested")
	}
	_ = f.h.hitlManager.ResolveInterrupt(id, "reject", "no", nil)
	<-done
	var convID string
	_ = f.db.QueryRow(`SELECT id FROM conversations LIMIT 1`).Scan(&convID)
	rows, _ := f.db.ListDelegations(convID)
	if rows[0].Status != database.DelegationDenied || rows[0].DenialCode != delegation.CodeApprovalDenied || f.m.delegateCalls != 0 {
		t.Fatalf("row = %s/%s calls=%d", rows[0].Status, rows[0].DenialCode, f.m.delegateCalls)
	}
}

func TestDelegateTaskNotOfferedToBookkeepingRolesOrDelegates(t *testing.T) {
	f := newDelegationFx(t)
	tools := f.h.agent.ToolsForRole(nil)
	hasTool := func(defs []agent.Tool) bool {
		for _, d := range defs {
			if d.Function.Name == "delegate_task" {
				return true
			}
		}
		return false
	}
	if !hasTool(tools) {
		t.Fatal("registered tool missing from the default tool set")
	}
	// Per-turn filter: a role with framework tools disabled and no explicit entry never gets it.
	got := multiagent.FilterDelegateToolForTesting(context.Background(), tools, []string{"environment_context"}, multiagent.RoleProfile{DisableFrameworkTools: true}, f.cfg)
	if hasTool(got) {
		t.Fatal("continuity-style role must not get delegate_task")
	}
	if !hasTool(multiagent.FilterDelegateToolForTesting(context.Background(), tools, nil, multiagent.RoleProfile{}, f.cfg)) {
		t.Fatal("default role keeps it")
	}
	dctx := delegation.WithTurn(context.Background(), delegation.Turn{IsDelegate: true})
	if hasTool(multiagent.FilterDelegateToolForTesting(dctx, tools, nil, multiagent.RoleProfile{}, f.cfg)) {
		t.Fatal("a delegate run must not get delegate_task")
	}
	off := false
	f.cfg.Delegation.Enabled = &off
	if hasTool(multiagent.FilterDelegateToolForTesting(context.Background(), tools, nil, multiagent.RoleProfile{}, f.cfg)) {
		t.Fatal("disabled config removes it")
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// With conversation HITL on for ALL tools, a delegate_task call asks a human exactly once: the delegation approval
// when the policy is ask, the conversation HITL when the policy is allow, nobody when it is deny. An ordinary tool
// still goes through the generic HITL.
func TestConversationHITLDoesNotDoublePromptDelegateTask(t *testing.T) {
	f := newDelegationFx(t)
	conv, err := f.db.CreateConversation("t", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	req, err := f.db.EnsureParticipant(conv.ID, database.ParticipantInput{ChannelID: "claude-ch", ChannelName: "Claude", Provider: "claude", Model: "opus"})
	if err != nil {
		t.Fatal(err)
	}
	f.h.hitlManager.ActivateConversation(conv.ID, &HITLRequest{Enabled: true, Mode: "approval", Reviewer: "human"}) // all tools
	p := authctx.NewPrincipal(f.userID, "operator1", database.RBACScopeAll, f.perms)
	ctx := authctx.WithPrincipal(context.Background(), p)
	ctx = mcp.WithMCPConversationID(ctx, conv.ID)
	ctx = mcp.WithMCPActingParticipantID(ctx, req.ID)
	args := `{"target":"gpt-ch","objective":"analyse"}`
	pending := func(tool string) int {
		var n int
		_ = f.db.QueryRow(`SELECT COUNT(*) FROM hitl_interrupts WHERE conversation_id = ? AND tool_name = ?`, conv.ID, tool).Scan(&n)
		return n
	}
	intercept := func(tool, a string) chan error {
		ch := make(chan error, 1)
		go func() {
			_, err := f.h.interceptHITLForEinoTool(ctx, func(error) {}, conv.ID, "", nil, tool, a)
			ch <- err
		}()
		return ch
	}
	// ask (default): the delegation service will ask, the generic HITL stays silent.
	select {
	case err := <-intercept("delegate_task", args):
		if err != nil || pending("delegate_task") != 0 {
			t.Fatalf("policy ask: err=%v interrupts=%d", err, pending("delegate_task"))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("policy ask: the generic HITL must not wait for delegate_task")
	}
	// deny: refused without asking anyone.
	f.cfg.Delegation.Default = config.DelegationPolicyDeny
	select {
	case err := <-intercept("delegate_task", args):
		if err != nil || pending("delegate_task") != 0 {
			t.Fatalf("policy deny: err=%v interrupts=%d", err, pending("delegate_task"))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("policy deny must not prompt")
	}
	// allow: the conversation HITL applies, once.
	f.cfg.Delegation.Default = config.DelegationPolicyAllow
	done := intercept("delegate_task", args)
	waitFor := func(tool string) string {
		var id string
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && id == ""; time.Sleep(25 * time.Millisecond) {
			_ = f.db.QueryRow(`SELECT id FROM hitl_interrupts WHERE conversation_id = ? AND tool_name = ? AND status = 'pending'`, conv.ID, tool).Scan(&id)
		}
		return id
	}
	id := waitFor("delegate_task")
	if id == "" {
		t.Fatal("policy allow with conversation HITL on must ask through the conversation HITL")
	}
	if err := f.h.hitlManager.ResolveInterrupt(id, "approve", "", nil); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || pending("delegate_task") != 1 {
		t.Fatalf("policy allow: err=%v interrupts=%d", err, pending("delegate_task"))
	}
	// An ordinary tool is unaffected.
	other := intercept("nmap", `{}`)
	oid := waitFor("nmap")
	if oid == "" {
		t.Fatal("ordinary tools must still be intercepted")
	}
	_ = f.h.hitlManager.ResolveInterrupt(oid, "approve", "", nil)
	<-other
}

func TestCancelDelegationAfterCompletionIs409AndCancelReasonIsSurfaced(t *testing.T) {
	f := newDelegationFx(t)
	conv, _ := f.db.CreateConversation("t", database.ConversationCreateMeta{})
	d := &database.Delegation{ConversationID: conv.ID, RequestedByUserID: f.userID, Objective: "x", Status: database.DelegationApproved}
	if err := f.db.CreateDelegation(d); err != nil {
		t.Fatal(err)
	}
	f.db.MarkDelegationRunning(d.ID, "run-1")
	if code, body := f.call(http.MethodPost, "/api/delegations/"+d.ID+"/cancel", nil); code != http.StatusOK {
		t.Fatalf("cancel = %d %v", code, body)
	}
	if code, _ := f.call(http.MethodPost, "/api/delegations/"+d.ID+"/cancel", nil); code != http.StatusConflict {
		t.Fatalf("second cancel = %d", code)
	}
	code, body := f.call(http.MethodGet, "/api/delegations/"+d.ID, nil)
	row, _ := body["delegation"].(map[string]any)
	if code != http.StatusOK || row["cancelReason"] != "user" || row["runId"] != "run-1" || row["status"] != "cancelled" {
		t.Fatalf("get = %d %v", code, row)
	}
}
