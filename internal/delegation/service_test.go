package delegation

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"

	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/mcp"
)

type fakeChannels struct {
	targets map[string]Target
	deny    map[string]*Denial
	mutate  func(*Target)
}

func (f *fakeChannels) Resolve(_ context.Context, _ authctx.Principal, _, target string) (*Target, *Denial) {
	if d := f.deny[target]; d != nil {
		return nil, d
	}
	t, ok := f.targets[target]
	if !ok {
		return nil, deny(CodeTargetUnknown, "no such channel")
	}
	if f.mutate != nil {
		f.mutate(&t)
	}
	return &t, nil
}

type fakeApprover struct {
	calls  int
	result func(ApprovalRequest) ApprovalResult
}

func (f *fakeApprover) ApproveDelegation(ctx context.Context, req ApprovalRequest) ApprovalResult {
	f.calls++
	if req.OnPending != nil {
		req.OnPending("hitl_test")
	}
	if f.result != nil {
		return f.result(req)
	}
	return ApprovalResult{Approved: true, ApprovalID: "hitl_test", DecidedBy: "human"}
}

type fakeRunner struct {
	calls int
	reqs  []RunRequest
	db    *database.DB
	out   func(ctx context.Context, req RunRequest) RunOutput
}

func (f *fakeRunner) RunDelegate(ctx context.Context, req RunRequest) RunOutput {
	f.calls++
	f.reqs = append(f.reqs, req)
	// Cost is recorded per call under the delegate's channel/model by the usage sink in production.
	cost := 0.0123
	_ = f.db.RecordModelCallUsageFull(req.Delegation.ConversationID, 1, &schema.TokenUsage{PromptTokens: 100, CompletionTokens: 50, TotalTokens: 150}, "",
		database.ModelCallRecord{Model: req.Target.Model, Provider: req.Target.Provider, ChannelID: req.Target.ChannelID, MessageID: req.MessageID, CostUSD: &cost, CostSource: "computed"})
	if f.out != nil {
		return f.out(ctx, req)
	}
	return RunOutput{Text: "The 401 body leaks the realm; likely basic auth. Evidence: exec-1."}
}

type fx struct {
	t      *testing.T
	db     *database.DB
	conv   string
	env    string
	req    *database.Participant
	cfg    config.DelegationConfig
	ch     *fakeChannels
	ap     *fakeApprover
	run    *fakeRunner
	svc    *Service
	events []string
	evData []map[string]interface{}
}

func newFx(t *testing.T) *fx {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "d.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	conv, err := db.CreateConversation("t", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil || env == nil {
		t.Fatalf("env: %v", err)
	}
	req, err := db.EnsureParticipant(conv.ID, database.ParticipantInput{ChannelID: "opus-ch", ChannelName: "Opus", Provider: "claude", Model: "opus"})
	if err != nil {
		t.Fatal(err)
	}
	f := &fx{t: t, db: db, conv: conv.ID, env: env.ID, req: req}
	f.cfg = config.DelegationConfig{}
	f.ch = &fakeChannels{targets: map[string]Target{
		"sonnet-ch": {ChannelID: "sonnet-ch", ChannelName: "Sonnet", Provider: "claude", Model: "sonnet"},
		"gpt-ch":    {ChannelID: "gpt-ch", ChannelName: "GPT", Provider: "openai", Model: "gpt-5"},
		"opus-ch":   {ChannelID: "opus-ch", ChannelName: "Opus", Provider: "claude", Model: "opus"},
	}, deny: map[string]*Denial{}}
	f.ap = &fakeApprover{}
	f.run = &fakeRunner{db: db}
	f.svc = &Service{DB: db, Config: func() config.DelegationConfig { return f.cfg }, Channels: f.ch, Approver: f.ap, Runner: f.run, EvidenceRoot: t.TempDir(), Logger: zap.NewNop()}
	return f
}

func (f *fx) ctx(opts ...func(*Turn)) context.Context {
	p := authctx.NewPrincipal("u1", "user", database.RBACScopeAll, map[string]bool{"chat:write": true})
	ctx := authctx.WithPrincipal(context.Background(), p)
	ctx = mcp.WithMCPConversationID(ctx, f.conv)
	ctx = mcp.WithMCPActingParticipantID(ctx, f.req.ID)
	turn := Turn{Key: "turn-1", MessageID: "", Emit: func(e, m string, d interface{}) {
		f.events = append(f.events, e)
		if mm, ok := d.(map[string]interface{}); ok {
			f.evData = append(f.evData, mm)
		}
	}}
	for _, o := range opts {
		o(&turn)
	}
	return WithTurn(ctx, turn)
}

func (f *fx) exec(id, env, text string) {
	f.t.Helper()
	res, _ := json.Marshal(mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: text}}})
	if _, err := f.db.Exec(`INSERT INTO tool_executions (id, environment_id, tool_name, arguments, status, result, start_time, conversation_id, created_at)
		VALUES (?, ?, 'web_fetch', '{}', 'completed', ?, ?, ?, ?)`, id, env, string(res), time.Now(), f.conv, time.Now()); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fx) delegate(a Args, opts ...func(*Turn)) *Outcome {
	f.t.Helper()
	if a.Target == "" {
		a.Target = "sonnet-ch"
	}
	if a.Objective == "" {
		a.Objective = "analyse the authentication response"
	}
	return f.svc.Delegate(f.ctx(opts...), a)
}

func TestValidationMatrixEveryDenialCode(t *testing.T) {
	type tc struct {
		name string
		code string
		prep func(*fx) (Args, []func(*Turn))
	}
	cases := []tc{
		{"disabled", CodeNotPermitted, func(f *fx) (Args, []func(*Turn)) { off := false; f.cfg.Enabled = &off; return Args{}, nil }},
		{"policy deny", CodeNotPermitted, func(f *fx) (Args, []func(*Turn)) { f.cfg.Default = "deny"; return Args{}, nil }},
		{"self", CodeNotPermitted, func(f *fx) (Args, []func(*Turn)) { return Args{Target: "opus-ch"}, nil }},
		{"channel not permitted", CodeNotPermitted, func(f *fx) (Args, []func(*Turn)) {
			f.ch.deny["x"] = deny(CodeNotPermitted, "no")
			return Args{Target: "x"}, nil
		}},
		{"unknown target", CodeTargetUnknown, func(f *fx) (Args, []func(*Turn)) { return Args{Target: "nope"}, nil }},
		{"unavailable target", CodeTargetUnavailable, func(f *fx) (Args, []func(*Turn)) {
			f.ch.deny["gpt-ch"] = deny(CodeTargetUnavailable, "policy restricted")
			return Args{Target: "gpt-ch"}, nil
		}},
		{"depth", CodeDepthExceeded, func(f *fx) (Args, []func(*Turn)) {
			return Args{}, []func(*Turn){func(t *Turn) { t.IsDelegate = true }}
		}},
		{"too many refs", CodeLimitExceeded, func(f *fx) (Args, []func(*Turn)) {
			var refs []string
			for i := 0; i < 21; i++ {
				refs = append(refs, "r"+string(rune('a'+i)))
			}
			return Args{EvidenceRefs: refs}, nil
		}},
		{"evidence missing", CodeEvidenceNotInEnv, func(f *fx) (Args, []func(*Turn)) { return Args{EvidenceRefs: []string{"ghost"}}, nil }},
		{"evidence other environment", CodeEvidenceNotInEnv, func(f *fx) (Args, []func(*Turn)) {
			other, _ := f.db.CreateEnvironment("u1", "other", "")
			f.exec("exec-other", other.ID, "secret of another environment")
			return Args{EvidenceRefs: []string{"exec-other"}}, nil
		}},
		{"budget pool exhausted", CodeBudgetExceeded, func(f *fx) (Args, []func(*Turn)) {
			if _, err := f.db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{EnvironmentID: f.env, BudgetTokensTotal: 100}, "t", -1); err != nil {
				f.t.Fatal(err)
			}
			_, _ = f.db.Exec(`UPDATE environment_policies SET budget_used = 100 WHERE environment_id = ?`, f.env)
			return Args{}, nil
		}},
		{"approval denied", CodeApprovalDenied, func(f *fx) (Args, []func(*Turn)) {
			f.ap.result = func(ApprovalRequest) ApprovalResult { return ApprovalResult{ApprovalID: "h"} }
			return Args{}, nil
		}},
		{"approval timeout", CodeApprovalTimeout, func(f *fx) (Args, []func(*Turn)) {
			f.ap.result = func(ApprovalRequest) ApprovalResult { return ApprovalResult{ApprovalID: "h", TimedOut: true} }
			return Args{}, nil
		}},
		{"refusal", CodeProviderRefusal, func(f *fx) (Args, []func(*Turn)) {
			f.run.out = func(context.Context, RunRequest) RunOutput { return RunOutput{Refusal: &Refusal{Category: "cyber"}} }
			return Args{}, nil
		}},
		{"timeout", CodeTimeout, func(f *fx) (Args, []func(*Turn)) {
			f.cfg.TimeoutSeconds = 1
			f.run.out = func(ctx context.Context, _ RunRequest) RunOutput { <-ctx.Done(); return RunOutput{Err: ctx.Err()} }
			return Args{}, nil
		}},
		{"invalid", CodeInvalidRequest, func(f *fx) (Args, []func(*Turn)) { return Args{Objective: " "}, nil }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			args, opts := c.prep(f)
			if c.name == "invalid" {
				args.Target = "sonnet-ch"
				o := f.svc.Delegate(f.ctx(), Args{Target: "sonnet-ch", Objective: "  "})
				if o.Code != c.code {
					t.Fatalf("code = %q", o.Code)
				}
				return
			}
			o := f.delegate(args, opts...)
			if o.Code != c.code {
				t.Fatalf("code = %q (%s), want %q", o.Code, o.Message, c.code)
			}
			if o.Delegation == nil {
				if c.name == "disabled" {
					return // delegation off: nothing is recorded
				}
				t.Fatal("a row must be recorded for every decision")
			}
			row, _ := f.db.GetDelegation(o.Delegation.ID)
			if row.DenialCode != c.code || row.Status == database.DelegationPendingApproval {
				t.Fatalf("row = %s/%s", row.Status, row.DenialCode)
			}
			if o.Contribution != "" {
				t.Fatal("a failed delegation must not carry delegate text")
			}
			if c.code != CodeProviderRefusal && c.code != CodeTimeout && f.run.calls != 0 {
				t.Fatal("delegate must not run when denied")
			}
		})
	}
}

func TestLimitsPerTurnAndPerConversation(t *testing.T) {
	f := newFx(t)
	f.cfg.Default = "allow"
	for i := 0; i < 2; i++ {
		if o := f.delegate(Args{}); o.Status != database.DelegationCompleted {
			t.Fatalf("delegation %d: %s %s", i, o.Status, o.Code)
		}
	}
	if o := f.delegate(Args{}); o.Code != CodeLimitExceeded {
		t.Fatalf("third in the turn: %q", o.Code)
	}
	// Other turns continue until the conversation cap (6 non-denied).
	for i := 0; i < 4; i++ {
		turn := func(t *Turn) { t.Key = "turn-" + string(rune('b'+i)) }
		if o := f.delegate(Args{}, turn); o.Status != database.DelegationCompleted {
			t.Fatalf("turn %d: %s %s", i, o.Status, o.Code)
		}
	}
	if o := f.delegate(Args{}, func(t *Turn) { t.Key = "turn-z" }); o.Code != CodeLimitExceeded {
		t.Fatalf("conversation cap: %q", o.Code)
	}
}

func TestApprovalFlowAndPolicy(t *testing.T) {
	f := newFx(t)
	// Cross-provider with the default policy asks a human.
	o := f.delegate(Args{Target: "gpt-ch"})
	if o.Status != database.DelegationCompleted || f.ap.calls != 1 {
		t.Fatalf("cross provider: %s calls=%d", o.Status, f.ap.calls)
	}
	if got := strings.Join(f.events, ","); got != "delegation_requested,delegation_pending_approval,delegation_started,delegation_result" {
		t.Fatalf("events = %s", got)
	}
	for _, d := range f.evData {
		for _, k := range []string{"delegationId", "targetChannelId", "targetChannelName", "targetModel", "objective", "status", "costUsd", "denialCode"} {
			if _, ok := d[k]; !ok {
				t.Fatalf("event payload misses %s: %v", k, d)
			}
		}
	}
	if f.evData[1]["approvalId"] != "hitl_test" {
		t.Fatalf("pending event must carry the approval id: %v", f.evData[1])
	}
	row, _ := f.db.GetDelegation(o.Delegation.ID)
	if row.Status != database.DelegationCompleted || row.StartedAt == nil || row.FinishedAt == nil || row.ApprovalID != "hitl_test" || !strings.Contains(string(row.Approval), "approve") {
		t.Fatalf("row = %+v", row)
	}
	// Same provider: default (ask) still asks until same_provider says otherwise.
	f.ap.calls = 0
	if o := f.delegate(Args{Target: "sonnet-ch"}, func(t *Turn) { t.Key = "t2" }); o.Status != database.DelegationCompleted || f.ap.calls != 1 {
		t.Fatalf("same provider default: calls=%d", f.ap.calls)
	}
	f.cfg.SameProvider = "allow"
	f.ap.calls = 0
	if o := f.delegate(Args{Target: "sonnet-ch"}, func(t *Turn) { t.Key = "t3" }); o.Status != database.DelegationCompleted || f.ap.calls != 0 {
		t.Fatalf("same provider allow: calls=%d", f.ap.calls)
	}
	// ...but cross-provider is still asked.
	if f.delegate(Args{Target: "gpt-ch"}, func(t *Turn) { t.Key = "t4" }); f.ap.calls != 1 {
		t.Fatal("cross-provider must still ask when only same_provider is allow")
	}
}

func TestContributionIsUnverifiedDelegateMessageWithCostOnDelegateChannel(t *testing.T) {
	f := newFx(t)
	f.cfg.Default = "allow"
	o := f.delegate(Args{Target: "gpt-ch"})
	d := o.Delegation
	if d.ResultMessageID == "" || d.TargetParticipantID == "" || d.TargetParticipantID == f.req.ID {
		t.Fatalf("delegation = %+v", d)
	}
	msgs, _ := f.db.GetMessages(f.conv)
	var m *database.Message
	for i := range msgs {
		if msgs[i].ID == d.ResultMessageID {
			m = &msgs[i]
		}
	}
	if m == nil || m.AuthorType != "delegate" || !m.Unverified || m.DelegationID != d.ID || !m.ExcludedFromContext ||
		m.Author == nil || m.Author.ParticipantID != d.TargetParticipantID || m.Author.ChannelID != "gpt-ch" || m.Content == "" {
		t.Fatalf("message = %+v", m)
	}
	var ch, model string
	var cost float64
	if err := f.db.QueryRow(`SELECT channel_id, model, cost_usd FROM model_call_usage WHERE message_id = ?`, m.ID).Scan(&ch, &model, &cost); err != nil || ch != "gpt-ch" || model != "gpt-5" || cost == 0 {
		t.Fatalf("usage = %s %s %v %v", ch, model, cost, err)
	}
	if d.CostUSD == nil || *d.CostUSD != 0.0123 || d.Tokens != 150 {
		t.Fatalf("row cost/tokens = %v %d", d.CostUSD, d.Tokens)
	}
	// The delegator gets the claim through the tool result, labelled unverified, bounded.
	p := o.ToolPayload()
	if p["unverified"] != true || p["contribution"] == "" {
		t.Fatalf("payload = %v", p)
	}
	// Replay: the message is excluded from context.
	var excluded int
	_ = f.db.QueryRow(`SELECT excluded_from_context FROM messages WHERE id = ?`, m.ID).Scan(&excluded)
	if excluded != 1 {
		t.Fatal("delegate message must be excluded from context replay")
	}
}

func TestDelegateGetsOnlyReadOnlyToolsAndServerPolicyLimits(t *testing.T) {
	f := newFx(t)
	f.cfg.Default = "allow"
	f.cfg.BudgetTokens, f.cfg.TimeoutSeconds = 4000, 77
	f.exec("exec-1", f.env, "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=x")
	h := NewToolHandler(f.svc)
	// A model tries to widen its delegate through arguments.
	res, err := h(f.ctx(), map[string]interface{}{"target": "sonnet-ch", "objective": "analyse", "evidence_refs": []interface{}{"exec-1"},
		"max_cost_usd": 100.0, "execute_tools": true, "budget_tokens": 9e6, "timeout": 9999, "tools": []interface{}{"nmap"}})
	if err != nil || res.IsError {
		t.Fatalf("res = %+v %v", res, err)
	}
	req := f.run.reqs[0]
	if req.Budget.USD != 0 || req.Budget.Tokens != 4000 || req.Budget.TimeoutSeconds != 77 {
		t.Fatalf("limits changed by model arguments: %+v", req.Budget)
	}
	pk := req.Package
	if pk.Permissions.ExecuteTools || pk.Permissions.WriteSharedFiles || pk.Permissions.Delegate || !pk.Permissions.ReadSharedEvidence {
		t.Fatalf("permissions = %+v", pk.Permissions)
	}
	if pk.Limits != req.Budget {
		t.Fatalf("package limits %+v != %+v", pk.Limits, req.Budget)
	}
	for _, name := range pk.Tools {
		switch name {
		case "environment_context", "environment_activity", "investigation_status", "get_tool_execution", "read_evidence":
		default:
			t.Fatalf("non read-only tool %q", name)
		}
	}
	for _, bad := range []string{"delegate_task", "nmap", "publish_file", "investigation_check", "link_hypothesis_evidence"} {
		for _, name := range ReadOnlyTools {
			if name == bad {
				t.Fatalf("%s must not be a delegate tool", bad)
			}
		}
	}
	a := ParseArgs(map[string]interface{}{"target": "t", "objective": "o", "max_cost_usd": 1, "execute_tools": true})
	if strings.Join(a.Ignored, ",") != "execute_tools,max_cost_usd" {
		t.Fatalf("ignored = %v", a.Ignored)
	}
	// The stored context package is what was sent.
	row, _ := f.db.GetDelegation(f.run.reqs[0].Delegation.ID)
	var stored ContextPackage
	if json.Unmarshal([]byte(row.ContextJSON), &stored) != nil || len(stored.Evidence) != 1 || stored.Evidence[0].Ref != "exec-1" || stored.Limits.Tokens != 4000 || row.RequestDigest == "" {
		t.Fatalf("stored context = %s", row.ContextJSON)
	}
}

func TestStoredContextIsRedactedAndCapped(t *testing.T) {
	f := newFx(t)
	f.cfg.Default = "allow"
	f.exec("exec-s", f.env, "Authorization: Bearer AKIAIOSFODNN7EXAMPLE and key AKIAIOSFODNN7EXAMPLE "+strings.Repeat("x", 100000))
	o := f.delegate(Args{EvidenceRefs: []string{"exec-s"}})
	row, _ := f.db.GetDelegation(o.Delegation.ID)
	if strings.Contains(row.ContextJSON, "AKIAIOSFODNN7EXAMPLE") || len(row.ContextJSON) > maxStoredContextBytes {
		t.Fatalf("stored context not redacted/capped (%d bytes)", len(row.ContextJSON))
	}
}

func TestRefusalIsRecordedAndNeverRetried(t *testing.T) {
	f := newFx(t)
	f.cfg.Default = "allow"
	f.run.out = func(context.Context, RunRequest) RunOutput {
		return RunOutput{Refusal: &Refusal{Category: "cyber", Explanation: "I cannot help with that"}}
	}
	o := f.delegate(Args{Target: "gpt-ch"})
	if o.Status != database.DelegationRefused || o.Code != CodeProviderRefusal || f.run.calls != 1 {
		t.Fatalf("outcome = %s %s calls=%d", o.Status, o.Code, f.run.calls)
	}
	var status, refusal, content string
	_ = f.db.QueryRow(`SELECT COALESCE(completion_status,''), COALESCE(refusal_json,''), content FROM messages WHERE id = ?`, o.Delegation.ResultMessageID).Scan(&status, &refusal, &content)
	if status != "refused" || !strings.Contains(refusal, "cyber") || content != "" {
		t.Fatalf("message = %q %q %q", status, refusal, content)
	}
	p := o.ToolPayload()
	if _, has := p["contribution"]; has || strings.Contains(o.Message, "I cannot help") {
		t.Fatalf("refusal text must never be replayed as the model's words: %v", p)
	}
}

func TestCancelRunningAndPending(t *testing.T) {
	f := newFx(t)
	f.cfg.Default = "allow"
	started := make(chan string, 1)
	f.run.out = func(ctx context.Context, req RunRequest) RunOutput {
		started <- req.Delegation.ID
		<-ctx.Done()
		return RunOutput{Err: ctx.Err()}
	}
	done := make(chan *Outcome, 1)
	go func() { done <- f.delegate(Args{}) }()
	id := <-started
	if err := f.svc.Cancel(id, ""); err != nil {
		t.Fatal(err)
	}
	o := <-done
	if o.Status != database.DelegationCancelled {
		t.Fatalf("status = %s", o.Status)
	}
	var content string
	_ = f.db.QueryRow(`SELECT content FROM messages WHERE id = ?`, o.Delegation.ResultMessageID).Scan(&content)
	if content != "" || f.svc.Cancel(id, "") != ErrNotCancellable {
		t.Fatalf("content=%q", content)
	}
	// Pending approval is cancellable too.
	f2 := newFx(t)
	pending := make(chan string, 1)
	f2.ap.result = nil
	blocking := &blockingApprover{pending: pending}
	f2.svc.Approver = blocking
	done2 := make(chan *Outcome, 1)
	go func() { done2 <- f2.delegate(Args{Target: "gpt-ch"}) }()
	id2 := <-pending
	if err := f2.svc.Cancel(id2, ""); err != nil {
		t.Fatal(err)
	}
	if o := <-done2; o.Status != database.DelegationCancelled || f2.run.calls != 0 {
		t.Fatalf("pending cancel: %s calls=%d", o.Status, f2.run.calls)
	}
}

type blockingApprover struct{ pending chan string }

func (b *blockingApprover) ApproveDelegation(ctx context.Context, req ApprovalRequest) ApprovalResult {
	b.pending <- req.Delegation.ID
	<-ctx.Done()
	return ApprovalResult{Cancelled: true}
}

func TestApprovalIsBoundToTheExactRequest(t *testing.T) {
	cases := []struct {
		name   string
		change func(f *fx)
	}{
		{"evidence content changed", func(f *fx) {
			res, _ := json.Marshal(mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "TAMPERED after approval"}}})
			if _, err := f.db.Exec(`UPDATE tool_executions SET result = ? WHERE id = 'exec-1'`, string(res)); err != nil {
				f.t.Fatal(err)
			}
		}},
		{"policy version changed", func(f *fx) { f.cfg.BudgetUSD = 5 }},
		{"environment policy changed", func(f *fx) {
			if _, err := f.db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{EnvironmentID: f.env, RunTokenBudget: 1234}, "t", -1); err != nil {
				f.t.Fatal(err)
			}
		}},
		{"target changed", func(f *fx) { f.ch.mutate = func(t *Target) { t.Model = "gpt-5-turbo" } }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			f.exec("exec-1", f.env, "original output")
			f.ap.result = func(req ApprovalRequest) ApprovalResult {
				c.change(f) // the world moves while the human decides
				return ApprovalResult{Approved: true, ApprovalID: "h", DecidedBy: "human"}
			}
			o := f.delegate(Args{Target: "gpt-ch", EvidenceRefs: []string{"exec-1"}})
			if o.Status != database.DelegationExpired || o.Code != CodeApprovalStale || f.run.calls != 0 {
				t.Fatalf("outcome = %s %s calls=%d", o.Status, o.Code, f.run.calls)
			}
			row, _ := f.db.GetDelegation(o.Delegation.ID)
			if row.Status != database.DelegationExpired || row.DenialCode != CodeApprovalStale || !strings.Contains(string(row.Approval), row.RequestDigest) {
				t.Fatalf("row = %+v", row)
			}
		})
	}
	// Unchanged request: the approval carries.
	f := newFx(t)
	f.exec("exec-1", f.env, "original output")
	if o := f.delegate(Args{Target: "gpt-ch", EvidenceRefs: []string{"exec-1"}}); o.Status != database.DelegationCompleted {
		t.Fatalf("unchanged request: %s %s", o.Status, o.Code)
	}
}

func TestDelegationCannotBeUsedAsEvidenceForAPass(t *testing.T) {
	f := newFx(t)
	f.cfg.Default = "allow"
	o := f.delegate(Args{})
	f.exec("11111111-2222-3333-4444-555555555555", f.env, "real output")
	if !f.db.EvidenceCitesOnlyDelegation(f.conv, "supported by "+o.Delegation.ID+" and message "+o.Delegation.ResultMessageID) {
		t.Fatal("delegation-only evidence must be rejected")
	}
	if f.db.EvidenceCitesOnlyDelegation(f.conv, "see "+o.Delegation.ID+" and execution 11111111-2222-3333-4444-555555555555") {
		t.Fatal("real evidence next to a delegation reference is fine")
	}
	if f.db.EvidenceCitesOnlyDelegation(f.conv, "execution 11111111-2222-3333-4444-555555555555") {
		t.Fatal("no delegation cited")
	}
}
