package delegation

// Cross-provider delegation integration tests against a local STUB OpenAI-compatible provider (net/http/httptest).
// They verify plumbing and the security boundary (approval, projected context, tools, cost attribution, refusal and
// error handling, cancel). They say nothing about the quality of any real model.
//
// The delegate runner here is a thin test runner on top of the REAL OpenAI-compatible client (eino-ext openai
// ChatModel) talking real HTTP to the stub. The production runner lives in internal/handler (it imports this
// package), so it cannot be used here; internal/handler/delegation_test.go covers it with a fake model.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	einoopenai "github.com/cloudwego/eino-ext/components/model/openai"
	"github.com/cloudwego/eino/components/model"
	"github.com/cloudwego/eino/schema"

	"veritysec/internal/config"
	"veritysec/internal/database"
)

const stubModel = "stub-model-1"

type stubReq struct {
	Model    string
	Messages []map[string]interface{}
	Tools    []string
	Raw      string
}

// stubProvider speaks the OpenAI chat-completions protocol. Mode comes from the model suffix (":refuse",
// ":error402", ":error500", ":slow").
type stubProvider struct {
	srv    *httptest.Server
	mu     sync.Mutex
	reqs   []stubReq
	arrive chan struct{}
	delay  time.Duration
}

func newStub(t *testing.T) *stubProvider {
	t.Helper()
	s := &stubProvider{arrive: make(chan struct{}, 16), delay: 1200 * time.Millisecond}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *stubProvider) handle(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var in struct {
		Model    string                   `json:"model"`
		Stream   bool                     `json:"stream"`
		Messages []map[string]interface{} `json:"messages"`
		Tools    []struct {
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(body, &in)
	rec := stubReq{Model: in.Model, Messages: in.Messages, Raw: string(body)}
	for _, tl := range in.Tools {
		rec.Tools = append(rec.Tools, tl.Function.Name)
	}
	s.mu.Lock()
	s.reqs = append(s.reqs, rec)
	s.mu.Unlock()
	s.arrive <- struct{}{}

	mode := ""
	if i := strings.LastIndex(in.Model, ":"); i >= 0 {
		mode = in.Model[i+1:]
	}
	switch mode {
	case "error402":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"message":"Insufficient credits (stub)","type":"insufficient_quota"}}`))
		return
	case "error500":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"message":"stub internal error"}}`))
		return
	case "slow":
		select {
		case <-time.After(s.delay):
		case <-r.Context().Done():
		}
	}
	chars := 0
	for _, m := range in.Messages {
		if c, ok := m["content"].(string); ok {
			chars += len(c)
		}
	}
	text, finish := "STUB-PROVIDER analysis: received "+itoa(chars)+" chars [stub output, not a real model]", "stop"
	if mode == "refuse" {
		text, finish = "", "content_filter"
	}
	usage := map[string]int{"prompt_tokens": chars/4 + 1, "completion_tokens": 20, "total_tokens": chars/4 + 21}
	if in.Stream {
		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		write := func(v interface{}) {
			b, _ := json.Marshal(v)
			_, _ = w.Write([]byte("data: " + string(b) + "\n\n"))
			if fl != nil {
				fl.Flush()
			}
		}
		base := map[string]interface{}{"id": "c1", "object": "chat.completion.chunk", "model": stubModel}
		mk := func(extra map[string]interface{}) map[string]interface{} {
			m := map[string]interface{}{}
			for k, v := range base {
				m[k] = v
			}
			for k, v := range extra {
				m[k] = v
			}
			return m
		}
		write(mk(map[string]interface{}{"choices": []interface{}{map[string]interface{}{"index": 0, "delta": map[string]interface{}{"role": "assistant", "content": text}, "finish_reason": nil}}}))
		write(mk(map[string]interface{}{"choices": []interface{}{map[string]interface{}{"index": 0, "delta": map[string]interface{}{}, "finish_reason": finish}}}))
		write(mk(map[string]interface{}{"choices": []interface{}{}, "usage": usage}))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": "c1", "object": "chat.completion", "model": stubModel,
		"choices": []interface{}{map[string]interface{}{"index": 0, "finish_reason": finish, "message": map[string]interface{}{"role": "assistant", "content": text}}},
		"usage":   usage})
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func (s *stubProvider) requests() []stubReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]stubReq(nil), s.reqs...)
}

// allText is everything the stub received, as one string (the raw request bodies).
func (s *stubProvider) allText() string {
	var b strings.Builder
	for _, r := range s.requests() {
		b.WriteString(r.Raw)
	}
	return b.String()
}

// httpRunner is a test delegate runner: the real OpenAI-compatible client over real HTTP to the stub. It sends only
// what the service hands a delegate: the task system prompt, the handover brief, the projected user message and the
// read-only tool schemas.
type httpRunner struct {
	db        *database.DB
	baseURL   string
	pricing   config.AIConfig
	stream    bool
	ignoreCtx bool // simulate a delegate that keeps going after cancel (late result)
	started   chan string
}

func (r *httpRunner) RunDelegate(ctx context.Context, req RunRequest) RunOutput {
	if r.started != nil {
		r.started <- req.Delegation.ID
	}
	callCtx := ctx
	if r.ignoreCtx {
		callCtx = context.WithoutCancel(ctx)
	}
	cm, err := einoopenai.NewChatModel(callCtx, &einoopenai.ChatModelConfig{APIKey: "stub-dummy-key", BaseURL: r.baseURL, Model: req.Target.Model})
	if err != nil {
		return RunOutput{Err: err}
	}
	var tools []*schema.ToolInfo
	for _, n := range req.Package.Tools {
		tools = append(tools, &schema.ToolInfo{Name: n, Desc: n, ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{})})
	}
	sys := SystemPrompt
	if req.Brief != "" {
		sys += "\n\n" + req.Brief
	}
	msgs := []*schema.Message{schema.SystemMessage(sys), schema.UserMessage(ComposeUserMessage(req.Projection))}
	var resp *schema.Message
	if r.stream {
		sr, serr := cm.Stream(callCtx, msgs, model.WithTools(tools))
		if serr != nil {
			return RunOutput{Err: serr}
		}
		var chunks []*schema.Message
		for {
			c, rerr := sr.Recv()
			if rerr != nil {
				if rerr.Error() != "EOF" {
					sr.Close()
					return RunOutput{Err: rerr}
				}
				break
			}
			chunks = append(chunks, c)
		}
		sr.Close()
		if resp, err = schema.ConcatMessages(chunks); err != nil {
			return RunOutput{Err: err}
		}
	} else if resp, err = cm.Generate(callCtx, msgs, model.WithTools(tools)); err != nil {
		return RunOutput{Err: err}
	}
	if u := resp.ResponseMeta; u != nil && u.Usage != nil {
		base := strings.Split(req.Target.Model, ":")[0]
		cc := r.pricing.CostForCall(base, u.Usage.PromptTokens, u.Usage.CompletionTokens, 0, nil)
		_ = r.db.RecordModelCallUsageFull(req.Delegation.ConversationID, 1, u.Usage, "", database.ModelCallRecord{
			Model: req.Target.Model, Provider: req.Target.Provider, ChannelID: req.Target.ChannelID, MessageID: req.MessageID,
			CostUSD: cc.USD, CostSource: cc.Source, InputRate: cc.InputRate, OutputRate: cc.OutputRate, CachedRate: cc.CachedRate})
	}
	if resp.ResponseMeta != nil && resp.ResponseMeta.FinishReason == "content_filter" {
		return RunOutput{Refusal: &Refusal{Category: "content_filter", Explanation: "provider content filter (stub)"}}
	}
	return RunOutput{Text: resp.Content}
}

type cpFx struct {
	*fx
	stub *stubProvider
	run  *httpRunner
}

func newCP(t *testing.T, targetModel string) *cpFx {
	t.Helper()
	f := newFx(t)
	stub := newStub(t)
	f.ch.targets["stub-ch"] = Target{ChannelID: "stub-ch", ChannelName: "Stub OpenAI", Provider: "openai_compatible", Model: targetModel}
	free := config.AIConfig{Pricing: map[string]config.ModelPricing{stubModel: {Free: true, Note: "local stub"}}}
	r := &httpRunner{db: f.db, baseURL: stub.srv.URL + "/v1", pricing: free}
	f.svc.Runner = r
	f.svc.Brief = func(string, *database.Participant, Target) string {
		return "HANDOVER-BRIEF: bounded facts only (stub test)"
	}
	return &cpFx{fx: f, stub: stub, run: r}
}

// seedPrivateHistory fills the delegator's conversation with data that must never reach another provider.
func (c *cpFx) seedPrivateHistory() {
	c.t.Helper()
	for _, m := range [][2]string{
		{"user", "PRIVATE-USER-MSG-1 please look at /home/operator/private-workspace/secrets.txt"},
		{"assistant", "<thinking>PRIVATE-REASONING-BLOCK internal chain</thinking>DELEGATOR-ANSWER-1"},
		{"assistant", `[{"type":"thinking","thinking":"PRIVATE-THINKING-JSON","signature":"SIG-PRIVATE-123"},{"type":"redacted_thinking","data":"REDACTED-PRIVATE-BLOB"},{"type":"text","text":"DELEGATOR-ANSWER-2"}]`},
		{"user", "PRIVATE-USER-MSG-2 DELEGATOR-SYSTEM-PROMPT-MARKER"},
	} {
		if _, err := c.db.AddMessage(c.conv, m[0], m[1], nil); err != nil {
			c.t.Fatal(err)
		}
	}
}

var privateMarkers = []string{"PRIVATE-USER-MSG", "PRIVATE-REASONING-BLOCK", "PRIVATE-THINKING-JSON", "SIG-PRIVATE-123", "REDACTED-PRIVATE-BLOB",
	"DELEGATOR-ANSWER", "DELEGATOR-SYSTEM-PROMPT-MARKER", "private-workspace", "/home/operator", "secrets.txt", "thinking"}

func TestCrossProviderAlwaysAsksHumanAndNamesBothProviders(t *testing.T) {
	c := newCP(t, stubModel)
	c.cfg.SameProvider = "allow"
	c.exec("exec-1", c.env, "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=x")
	var got ApprovalRequest
	c.ap.result = func(req ApprovalRequest) ApprovalResult {
		got = req
		return ApprovalResult{Approved: true, ApprovalID: "h1", DecidedBy: "human"}
	}
	o := c.delegate(Args{Target: "stub-ch", EvidenceRefs: []string{"exec-1"}})
	if c.ap.calls != 1 || o.Status != database.DelegationCompleted {
		t.Fatalf("cross-provider must ask even with same_provider=allow: calls=%d status=%s %s", c.ap.calls, o.Status, o.Code)
	}
	if got.SameProvider || got.Requester.Provider != "claude" || got.Target.Provider != "openai_compatible" || got.Target.Model != stubModel {
		t.Fatalf("approval request = %+v requester=%+v", got.Target, got.Requester)
	}
	if len(got.Evidence) != 1 || got.Evidence[0].Ref != "exec-1" {
		t.Fatalf("approval must show the cited evidence: %+v", got.Evidence)
	}
	// The stream events (what the approval card is rendered from) name the target provider, model and channel.
	found := false
	for _, d := range c.evData {
		if d["targetProvider"] == "openai_compatible" && d["targetModel"] == stubModel && d["targetChannelName"] == "Stub OpenAI" {
			found = true
		}
	}
	if !found {
		t.Fatalf("events do not name the target provider/model: %v", c.evData)
	}
	// Same-provider with allow runs without asking (control).
	c.ap.calls = 0
	if o := c.delegate(Args{Target: "sonnet-ch"}, func(t *Turn) { t.Key = "t2" }); o.Status != database.DelegationCompleted && c.ap.calls != 0 {
		t.Fatalf("control: %d", c.ap.calls)
	}
}

func TestStubReceivesOnlyProjectedContext(t *testing.T) {
	c := newCP(t, stubModel)
	c.cfg.Default = "allow"
	c.exec("exec-1", c.env, "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=x")
	c.seedPrivateHistory()
	o := c.delegate(Args{Target: "stub-ch", Objective: "analyse the 401 response", EvidenceRefs: []string{"exec-1"}})
	if o.Status != database.DelegationCompleted {
		t.Fatalf("status = %s %s %s", o.Status, o.Code, o.Message)
	}
	reqs := c.stub.requests()
	if len(reqs) != 1 {
		t.Fatalf("stub requests = %d", len(reqs))
	}
	all := c.stub.allText()
	for _, want := range []string{"analyse the 401 response", `ref=\"exec-1\"`, "WWW-Authenticate", "HANDOVER-BRIEF", "contributing to another participant"} {
		if !strings.Contains(all, want) {
			t.Fatalf("stub request lacks %q:\n%s", want, all)
		}
	}
	for _, bad := range privateMarkers {
		if strings.Contains(all, bad) {
			t.Fatalf("private data %q reached the second provider:\n%s", bad, all)
		}
	}
	// Exactly a system message and one user message: no replayed history.
	if len(reqs[0].Messages) != 2 || reqs[0].Messages[0]["role"] != "system" || reqs[0].Messages[1]["role"] != "user" {
		t.Fatalf("messages = %v", reqs[0].Messages)
	}
	if strings.Contains(all, "opus") && strings.Contains(all, "Opus") {
		t.Fatalf("delegator identity leaked")
	}
}

func TestStubReceivesOnlyReadOnlyToolSchemas(t *testing.T) {
	c := newCP(t, stubModel)
	c.cfg.Default = "allow"
	o := c.delegate(Args{Target: "stub-ch"})
	if o.Status != database.DelegationCompleted {
		t.Fatalf("status = %s %s", o.Status, o.Code)
	}
	tools := c.stub.requests()[0].Tools
	want := map[string]bool{"environment_context": true, "environment_activity": true, "investigation_status": true, "get_tool_execution": true, "read_evidence": true}
	if len(tools) != len(want) {
		t.Fatalf("tools = %v", tools)
	}
	for _, n := range tools {
		if !want[n] {
			t.Fatalf("unexpected tool %q offered to the second provider: %v", n, tools)
		}
	}
}

func TestContributionUnverifiedAndCostAttributedToStubChannel(t *testing.T) {
	for _, stream := range []bool{false, true} {
		name := "generate"
		if stream {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			c := newCP(t, stubModel)
			c.cfg.Default = "allow"
			c.run.stream = stream
			o := c.delegate(Args{Target: "stub-ch"})
			if o.Status != database.DelegationCompleted || !strings.Contains(o.Contribution, "STUB-PROVIDER") {
				t.Fatalf("outcome = %s %s %q", o.Status, o.Code, o.Contribution)
			}
			msgs, _ := c.db.GetMessages(c.conv)
			var m *database.Message
			for i := range msgs {
				if msgs[i].ID == o.Delegation.ResultMessageID {
					m = &msgs[i]
				}
			}
			if m == nil || m.AuthorType != "delegate" || !m.Unverified || !m.ExcludedFromContext || m.Author == nil ||
				m.Author.ChannelID != "stub-ch" || m.Author.Model != stubModel || m.Author.Provider != "openai_compatible" {
				t.Fatalf("message = %+v", m)
			}
			var ch, mdl, src string
			var cost float64
			if err := c.db.QueryRow(`SELECT channel_id, model, cost_source, COALESCE(cost_usd,-1) FROM model_call_usage WHERE message_id = ?`, m.ID).Scan(&ch, &mdl, &src, &cost); err != nil {
				t.Fatal(err)
			}
			if ch != "stub-ch" || mdl != stubModel || src != config.CostSourceFree || cost != 0 {
				t.Fatalf("usage = %s %s %s %v", ch, mdl, src, cost)
			}
			if o.Delegation.CostUSD == nil || *o.Delegation.CostUSD != 0 || o.Delegation.Tokens == 0 {
				t.Fatalf("row cost/tokens = %v %d", o.Delegation.CostUSD, o.Delegation.Tokens)
			}
			if o.ToolPayload()["unverified"] != true {
				t.Fatalf("payload = %v", o.ToolPayload())
			}
		})
	}
	// Priced model: computed, not free.
	c := newCP(t, stubModel)
	c.cfg.Default = "allow"
	c.run.pricing = config.AIConfig{Pricing: map[string]config.ModelPricing{stubModel: {InputUSDPerMillion: 1, OutputUSDPerMillion: 2}}}
	o := c.delegate(Args{Target: "stub-ch"})
	var src string
	var cost float64
	if err := c.db.QueryRow(`SELECT cost_source, COALESCE(cost_usd,-1) FROM model_call_usage WHERE message_id = ?`, o.Delegation.ResultMessageID).Scan(&src, &cost); err != nil ||
		src != config.CostSourceComputed || cost <= 0 {
		t.Fatalf("priced usage = %s %v %v", src, cost, err)
	}
}

func TestStubRefusalRecordedAndNeverRetried(t *testing.T) {
	c := newCP(t, stubModel+":refuse")
	c.cfg.Default = "allow"
	o := c.delegate(Args{Target: "stub-ch"})
	if o.Status != database.DelegationRefused || o.Code != CodeProviderRefusal {
		t.Fatalf("outcome = %s %s", o.Status, o.Code)
	}
	if n := len(c.stub.requests()); n != 1 {
		t.Fatalf("a refusal must not be retried (on the stub or elsewhere): %d requests", n)
	}
	var status, content string
	_ = c.db.QueryRow(`SELECT COALESCE(completion_status,''), content FROM messages WHERE id = ?`, o.Delegation.ResultMessageID).Scan(&status, &content)
	if status != "refused" || content != "" || o.Contribution != "" {
		t.Fatalf("message = %q %q", status, content)
	}
}

func TestStubProviderErrorsFailTheDelegationWithoutContribution(t *testing.T) {
	for _, mode := range []string{"error402", "error500"} {
		t.Run(mode, func(t *testing.T) {
			c := newCP(t, stubModel+":"+mode)
			c.cfg.Default = "allow"
			o := c.delegate(Args{Target: "stub-ch"})
			if o.Status != database.DelegationFailed || o.Code != CodeTargetUnavailable {
				t.Fatalf("outcome = %s %s %s", o.Status, o.Code, o.Message)
			}
			if o.Contribution != "" {
				t.Fatalf("contribution = %q", o.Contribution)
			}
			var status, content string
			_ = c.db.QueryRow(`SELECT COALESCE(completion_status,''), content FROM messages WHERE id = ?`, o.Delegation.ResultMessageID).Scan(&status, &content)
			if status != "failed" || content != "" {
				t.Fatalf("message = %q %q", status, content)
			}
			if _, has := o.ToolPayload()["contribution"]; has {
				t.Fatal("failed delegation must not return a contribution")
			}
			if n := len(c.stub.requests()); n != 1 {
				t.Fatalf("no retry expected, stub saw %d requests", n)
			}
		})
	}
}

func TestSlowStubCancelDiscardsLateResult(t *testing.T) {
	for _, ignoreCtx := range []bool{false, true} {
		name := "runner honours cancel"
		if ignoreCtx {
			name = "runner ignores cancel (late result)"
		}
		t.Run(name, func(t *testing.T) {
			c := newCP(t, stubModel+":slow")
			c.cfg.Default = "allow"
			c.run.ignoreCtx = ignoreCtx
			c.run.started = make(chan string, 1)
			done := make(chan *Outcome, 1)
			go func() { done <- c.delegate(Args{Target: "stub-ch"}) }()
			id := <-c.run.started
			select {
			case <-c.stub.arrive: // the request really is in flight at the second provider
			case <-time.After(2 * time.Second):
				t.Fatal("stub never received the request")
			}
			if err := c.svc.Cancel(id, ""); err != nil {
				t.Fatal(err)
			}
			var o *Outcome
			select {
			case o = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("delegation did not end after cancel")
			}
			if o.Status != database.DelegationCancelled {
				t.Fatalf("status = %s", o.Status)
			}
			c.svc.Wait() // let an abandoned provider call return and be handled as a late result
			var content, status string
			_ = c.db.QueryRow(`SELECT content, COALESCE(completion_status,'') FROM messages WHERE id = ?`, o.Delegation.ResultMessageID).Scan(&content, &status)
			if content != "" || o.Contribution != "" || strings.Contains(o.Message, "STUB-PROVIDER") {
				t.Fatalf("late result created a contribution: %q %q", content, o.Contribution)
			}
			row, _ := c.db.GetDelegation(id)
			if row.Status != database.DelegationCancelled {
				t.Fatalf("row = %s", row.Status)
			}
		})
	}
}

func TestDelegatorReasoningBlocksNeverReachSecondProvider(t *testing.T) {
	c := newCP(t, stubModel)
	c.cfg.Default = "allow"
	c.seedPrivateHistory()
	// Evidence is the only conversation-derived content a delegate sees; reasoning blocks of the delegator's
	// assistant history must not appear in any form (tags, JSON blocks, signatures, redacted blobs).
	o := c.delegate(Args{Target: "stub-ch", Reason: "need a second opinion"})
	if o.Status != database.DelegationCompleted {
		t.Fatalf("status = %s %s", o.Status, o.Code)
	}
	all := c.stub.allText()
	for _, bad := range []string{"PRIVATE-REASONING-BLOCK", "PRIVATE-THINKING-JSON", "SIG-PRIVATE-123", "REDACTED-PRIVATE-BLOB", "redacted_thinking", `"type\":\"thinking`, "<thinking>"} {
		if strings.Contains(all, bad) {
			t.Fatalf("reasoning data %q reached the second provider:\n%s", bad, all)
		}
	}
	// And the stored context package (what GET /api/delegations/:id shows) is equally clean.
	row, _ := c.db.GetDelegation(o.Delegation.ID)
	for _, bad := range privateMarkers[:7] {
		if strings.Contains(row.ContextJSON, bad) {
			t.Fatalf("stored context contains %q", bad)
		}
	}
}
