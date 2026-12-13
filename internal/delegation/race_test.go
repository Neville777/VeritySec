package delegation

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"veritysec/internal/audit"
	"veritysec/internal/database"
)

type auditLog struct {
	mu      sync.Mutex
	entries []audit.Entry
}

func (a *auditLog) sink(e audit.Entry) {
	a.mu.Lock()
	a.entries = append(a.entries, e)
	a.mu.Unlock()
}

func (a *auditLog) byAction(action string) []audit.Entry {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []audit.Entry
	for _, e := range a.entries {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

func (f *fx) withAudit() *auditLog {
	l := &auditLog{}
	f.svc.AuditSink = l.sink
	return l
}

func (f *fx) messageContent(id string) (content, completion string) {
	f.t.Helper()
	_ = f.db.QueryRow(`SELECT content, COALESCE(completion_status,'') FROM messages WHERE id = ?`, id).Scan(&content, &completion)
	return
}

func (f *fx) delegateMessages() (n int, withContent int) {
	rows, err := f.db.Query(`SELECT content FROM messages WHERE delegation_id IS NOT NULL AND delegation_id <> ''`)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		_ = rows.Scan(&c)
		n++
		if strings.TrimSpace(c) != "" {
			withContent++
		}
	}
	return
}

// slowProvider blocks the delegate run until released, ignoring cancellation like a provider client that is slow to
// abort, then answers.
type slowProvider struct {
	started chan string
	release chan struct{}
	text    string
}

func newSlowProvider(text string) *slowProvider {
	return &slowProvider{started: make(chan string, 4), release: make(chan struct{}), text: text}
}

func (p *slowProvider) run(_ context.Context, req RunRequest) RunOutput {
	p.started <- req.Delegation.ID
	<-p.release
	return RunOutput{Text: p.text}
}

func TestLateResultAfterCancelIsDiscardedButCostIsKept(t *testing.T) {
	f := newFx(t)
	f.cfg.Default = "allow"
	log := f.withAudit()
	p := newSlowProvider("SECRET-LATE-CONTENT the 401 body leaks the realm")
	f.run.out = p.run
	done := make(chan *Outcome, 1)
	go func() { done <- f.delegate(Args{}) }()
	id := <-p.started
	if err := f.svc.Cancel(id, ""); err != nil {
		t.Fatal(err)
	}
	var o *Outcome
	select {
	case o = <-done: // returns promptly although the provider call is still in flight
	case <-time.After(5 * time.Second):
		t.Fatal("cancel did not release the delegator while the provider call was in flight")
	}
	if o.Status != database.DelegationCancelled || o.Contribution != "" {
		t.Fatalf("outcome = %s %q", o.Status, o.Contribution)
	}
	running, _ := f.db.GetDelegation(id)
	runID := running.RunID
	if runID == "" || running.CancelReason != database.CancelReasonUser {
		t.Fatalf("row = status %s run %q reason %q", running.Status, runID, running.CancelReason)
	}

	close(p.release) // the provider answers after the cancel
	f.svc.Wait()

	row, _ := f.db.GetDelegation(id)
	if row.Status != database.DelegationCancelled || row.ResultMessageID == "" || row.CancelReason != database.CancelReasonUser {
		t.Fatalf("late result changed the row: %+v", row)
	}
	if content, comp := f.messageContent(row.ResultMessageID); content != "" || comp != database.CompletionCancelled {
		t.Fatalf("contribution message was created from a late result: %q %q", content, comp)
	}
	if n, with := f.delegateMessages(); n != 1 || with != 0 {
		t.Fatalf("delegate messages = %d, with content = %d", n, with)
	}
	if row.Tokens != 150 || row.CostUSD == nil || *row.CostUSD <= 0 {
		t.Fatalf("late call cost is real money and must be on the row: tokens=%d cost=%v", row.Tokens, row.CostUSD)
	}
	tokens, cost, calls := f.db.DelegationUsage(row.ResultMessageID)
	var ch string
	_ = f.db.QueryRow(`SELECT channel_id FROM model_call_usage WHERE message_id = ?`, row.ResultMessageID).Scan(&ch)
	if tokens != 150 || cost == nil || calls != 1 || ch != "sonnet-ch" {
		t.Fatalf("usage under delegate channel: tokens=%d cost=%v calls=%d channel=%q", tokens, cost, calls, ch)
	}
	evs := log.byAction("delegation.late_result_discarded")
	if len(evs) != 1 {
		t.Fatalf("late_result_discarded events = %d", len(evs))
	}
	d := evs[0].Detail
	if d["runId"] != runID || d["statusAtArrival"] != database.DelegationCancelled || d["tokens"] != 150 || d["outcome"] != "completed" {
		t.Fatalf("audit detail = %v", d)
	}
	b, _ := json.Marshal(evs[0])
	if strings.Contains(string(b), "SECRET-LATE-CONTENT") {
		t.Fatal("the audit event must never carry the late content")
	}
	if !strings.Contains(row.LateResultJSON, "SECRET-LATE-CONTENT") || !strings.Contains(row.LateResultJSON, runID) {
		t.Fatalf("late_result_json = %s", row.LateResultJSON)
	}
	if o.ToolPayload()["contribution"] != nil {
		t.Fatal("a late result must not be returned to anyone")
	}
}

func TestLateResultAfterTimeoutIsDiscarded(t *testing.T) {
	f := newFx(t)
	f.cfg.Default = "allow"
	f.cfg.TimeoutSeconds = 1
	log := f.withAudit()
	p := newSlowProvider("too late")
	f.run.out = p.run
	start := time.Now()
	o := f.delegate(Args{})
	if o.Status != database.DelegationFailed || o.Code != CodeTimeout || time.Since(start) > 4*time.Second {
		t.Fatalf("outcome = %s %s after %s", o.Status, o.Code, time.Since(start))
	}
	close(p.release)
	f.svc.Wait()
	row, _ := f.db.GetDelegation(o.Delegation.ID)
	if row.Status != database.DelegationFailed || row.CancelReason != database.CancelReasonTimeout {
		t.Fatalf("row = %s reason %q", row.Status, row.CancelReason)
	}
	if content, _ := f.messageContent(row.ResultMessageID); content != "" {
		t.Fatalf("content = %q", content)
	}
	if len(log.byAction("delegation.late_result_discarded")) != 1 {
		t.Fatal("late result after a timeout must be audited")
	}
}

func TestRestartRecoveryThenStaleCompletion(t *testing.T) {
	f := newFx(t)
	f.cfg.Default = "allow"
	log := f.withAudit()
	p := newSlowProvider("answer from before the restart")
	f.run.out = p.run
	done := make(chan *Outcome, 1)
	go func() { done <- f.delegate(Args{}) }()
	id := <-p.started
	oldRun, _ := f.db.GetDelegation(id)

	if n := f.db.RecoverOrphanedDelegations(); n != 1 { // the "restart"
		t.Fatalf("recovered = %d", n)
	}
	row, _ := f.db.GetDelegation(id)
	if row.Status != database.DelegationCancelled || row.CancelReason != database.CancelReasonRestart {
		t.Fatalf("row after restart = %s reason %q", row.Status, row.CancelReason)
	}
	rowJSON, _ := json.Marshal(row)
	if !strings.Contains(string(rowJSON), `"cancelReason":"restart"`) {
		t.Fatalf("cancel_reason must be surfaced in the row JSON: %s", rowJSON)
	}
	// The pre-restart call returns after the row was recovered.
	close(p.release)
	o := <-done
	f.svc.Wait()
	if o.Status != database.DelegationCancelled || o.Contribution != "" {
		t.Fatalf("outcome = %s %q", o.Status, o.Contribution)
	}
	// And an explicit stale completion with the old run id, arriving through the same path a late call uses.
	stale := f.svc.conclude(row, nil, Target{ChannelID: "sonnet-ch", Model: "sonnet"}, row.ResultMessageID, oldRun.RunID, RunOutput{Text: "stale"}, context.Background(), context.Background(), Budget{}, false)
	if stale.Status != database.DelegationCancelled || stale.Contribution != "" {
		t.Fatalf("stale completion = %s %q", stale.Status, stale.Contribution)
	}
	after, _ := f.db.GetDelegation(id)
	if after.Status != database.DelegationCancelled || after.CancelReason != database.CancelReasonRestart {
		t.Fatalf("stale completion changed the row: %+v", after)
	}
	if content, _ := f.messageContent(after.ResultMessageID); content != "" {
		t.Fatalf("content = %q", content)
	}
	if len(log.byAction("delegation.late_result_discarded")) < 2 {
		t.Fatalf("both late results must be audited, got %d", len(log.byAction("delegation.late_result_discarded")))
	}
}

// runningRow creates a delegation that is already running under runID, with its (empty) delegate message.
func (f *fx) runningRow(runID string) (*database.Delegation, string) {
	f.t.Helper()
	d := &database.Delegation{ConversationID: f.conv, EnvironmentID: f.env, RequestedByParticipantID: f.req.ID, RequestedByUserID: "u1",
		TargetChannelID: "sonnet-ch", Objective: "x", Status: database.DelegationApproved}
	if err := f.db.CreateDelegation(d); err != nil {
		f.t.Fatal(err)
	}
	if !f.db.MarkDelegationRunning(d.ID, runID) {
		f.t.Fatal("mark running")
	}
	msg, _, err := f.db.AddDelegateMessage(f.conv, d.ID, "", database.ParticipantInput{ChannelID: "sonnet-ch", ChannelName: "Sonnet", Provider: "claude", Model: "sonnet"}, database.CompletionIncomplete, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	row, _ := f.db.GetDelegation(d.ID)
	return row, msg.ID
}

func TestTwoConcurrentCompletionsOnlyOneWins(t *testing.T) {
	f := newFx(t)
	log := f.withAudit()
	row, msgID := f.runningRow("run-1")
	tgt := Target{ChannelID: "sonnet-ch", Model: "sonnet", Provider: "claude"}
	var wg sync.WaitGroup
	outs := make([]*Outcome, 2)
	for i := range outs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			d := *row
			outs[i] = f.svc.conclude(&d, nil, tgt, msgID, "run-1", RunOutput{Text: []string{"first answer", "second answer"}[i]}, context.Background(), context.Background(), Budget{}, false)
		}(i)
	}
	wg.Wait()
	won := 0
	for _, o := range outs {
		if o.Status == database.DelegationCompleted && o.Contribution != "" {
			won++
		} else if o.Contribution != "" {
			t.Fatalf("loser returned a contribution: %+v", o)
		}
	}
	if won != 1 {
		t.Fatalf("winners = %d", won)
	}
	got, _ := f.db.GetDelegation(row.ID)
	content, _ := f.messageContent(msgID)
	if got.Status != database.DelegationCompleted || (content != "first answer" && content != "second answer") {
		t.Fatalf("status %s content %q", got.Status, content)
	}
	if len(log.byAction("delegation.late_result_discarded")) != 1 {
		t.Fatalf("the losing completion must be audited once, got %d", len(log.byAction("delegation.late_result_discarded")))
	}
}

func TestWrongRunIDCannotFinishARunningDelegation(t *testing.T) {
	f := newFx(t)
	row, msgID := f.runningRow("run-A")
	o := f.svc.conclude(row, nil, Target{ChannelID: "sonnet-ch"}, msgID, "run-B", RunOutput{Text: "from another attempt"}, context.Background(), context.Background(), Budget{}, false)
	got, _ := f.db.GetDelegation(row.ID)
	if o.Contribution != "" || got.Status != database.DelegationRunning || got.RunID != "run-A" {
		t.Fatalf("outcome %q, row %s run %s", o.Contribution, got.Status, got.RunID)
	}
	if content, _ := f.messageContent(msgID); content != "" {
		t.Fatalf("content = %q", content)
	}
}

func TestDoubleCancelAndCancelAfterCompleted(t *testing.T) {
	f := newFx(t)
	f.cfg.Default = "allow"
	o := f.delegate(Args{})
	if o.Status != database.DelegationCompleted {
		t.Fatal(o.Status)
	}
	if err := f.svc.Cancel(o.Delegation.ID, ""); err != ErrNotCancellable { // handler maps this to 409
		t.Fatalf("cancel after completed = %v", err)
	}
	if got, _ := f.db.GetDelegation(o.Delegation.ID); got.Status != database.DelegationCompleted || got.CancelReason != "" {
		t.Fatalf("row = %+v", got)
	}
	// Double cancel, sequential and concurrent: exactly one succeeds.
	row, _ := f.runningRow("run-x")
	if err := f.svc.Cancel(row.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Cancel(row.ID, ""); err != ErrNotCancellable {
		t.Fatalf("second cancel = %v", err)
	}
	row2, _ := f.runningRow("run-y")
	var okCount int32
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f.svc.Cancel(row2.ID, "") == nil {
				mu.Lock()
				okCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if okCount != 1 {
		t.Fatalf("concurrent cancels that succeeded = %d", okCount)
	}
}

type gateApprover struct {
	pending chan struct{}
	gate    chan struct{}
}

func (g *gateApprover) ApproveDelegation(ctx context.Context, req ApprovalRequest) ApprovalResult {
	g.pending <- struct{}{}
	select {
	case <-g.gate:
		return ApprovalResult{Approved: true, ApprovalID: "h", DecidedBy: "human"}
	case <-ctx.Done():
		return ApprovalResult{Cancelled: true}
	}
}

func TestApproveRacesCancel(t *testing.T) {
	f := newFx(t)
	f.cfg.MaxPerTurn, f.cfg.MaxPerConversation = 1000, 1000
	for i := 0; i < 25; i++ {
		ga := &gateApprover{pending: make(chan struct{}, 1), gate: make(chan struct{})}
		f.svc.Approver = ga
		done := make(chan *Outcome, 1)
		turn := "turn-" + strings.Repeat("x", i)
		go func() { done <- f.delegate(Args{Target: "gpt-ch"}, func(t *Turn) { t.Key = turn }) }()
		<-ga.pending
		pend, _ := f.db.ListDelegations(f.conv)
		id := pend[len(pend)-1].ID
		var cancelErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); close(ga.gate) }()
		go func() { defer wg.Done(); cancelErr = f.svc.Cancel(id, "") }()
		wg.Wait()
		o := <-done
		f.svc.Wait()
		row, _ := f.db.GetDelegation(id)
		content, _ := f.messageContent(row.ResultMessageID)
		if cancelErr == nil {
			if row.Status != database.DelegationCancelled || o.Contribution != "" || content != "" {
				t.Fatalf("iteration %d: cancel won but status=%s contribution=%q content=%q", i, row.Status, o.Contribution, content)
			}
		} else if row.Status != database.DelegationCompleted || o.Contribution == "" {
			t.Fatalf("iteration %d: cancel lost (%v) but status=%s", i, cancelErr, row.Status)
		}
	}
}

func TestResultAfterApprovalTimeoutOrStaleIsDiscarded(t *testing.T) {
	f := newFx(t)
	log := f.withAudit()
	f.ap.result = func(ApprovalRequest) ApprovalResult { return ApprovalResult{TimedOut: true, ApprovalID: "h"} }
	o := f.delegate(Args{Target: "gpt-ch"})
	if o.Status != database.DelegationExpired || o.Code != CodeApprovalTimeout {
		t.Fatalf("outcome = %s %s", o.Status, o.Code)
	}
	row, _ := f.db.GetDelegation(o.Delegation.ID)
	if row.CancelReason != database.CancelReasonApprovalTimeout {
		t.Fatalf("cancel_reason = %q", row.CancelReason)
	}
	// A human approval that arrives after the expiry does not resurrect it...
	if f.db.SetDelegationApproval(row.ID, database.DelegationApproved, "h", map[string]string{"decision": "approve"}) {
		t.Fatal("approval applied to an expired delegation")
	}
	if f.db.MarkDelegationRunning(row.ID, "late-run") {
		t.Fatal("an expired delegation must not start running")
	}
	// ...and a result arriving for it is discarded.
	late := f.svc.conclude(row, nil, Target{ChannelID: "gpt-ch"}, "", "late-run", RunOutput{Text: "late"}, context.Background(), context.Background(), Budget{}, false)
	after, _ := f.db.GetDelegation(row.ID)
	if late.Contribution != "" || after.Status != database.DelegationExpired || after.DenialCode != CodeApprovalTimeout {
		t.Fatalf("late = %+v row = %+v", late, after)
	}
	if n, _ := f.delegateMessages(); n != 0 {
		t.Fatalf("a delegate message exists for a delegation that never ran: %d", n)
	}
	if evs := log.byAction("delegation.late_result_discarded"); len(evs) != 1 || evs[0].Detail["statusAtArrival"] != database.DelegationExpired {
		t.Fatalf("audit = %v", evs)
	}
	// approval_stale behaves the same.
	f.exec("exec-1", f.env, "original")
	f.ap.result = func(ApprovalRequest) ApprovalResult {
		f.cfg.BudgetUSD = 9
		return ApprovalResult{Approved: true, ApprovalID: "h", DecidedBy: "human"}
	}
	o2 := f.delegate(Args{Target: "gpt-ch", EvidenceRefs: []string{"exec-1"}}, func(t *Turn) { t.Key = "t2" })
	if o2.Code != CodeApprovalStale {
		t.Fatalf("outcome = %s %s", o2.Status, o2.Code)
	}
	st := f.svc.conclude(o2.Delegation, nil, Target{ChannelID: "gpt-ch"}, "", "late-run", RunOutput{Text: "late"}, context.Background(), context.Background(), Budget{}, false)
	if got, _ := f.db.GetDelegation(o2.Delegation.ID); st.Contribution != "" || got.Status != database.DelegationExpired || got.DenialCode != CodeApprovalStale {
		t.Fatalf("row = %+v", got)
	}
}
