package delegation

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"veritysec/internal/audit"
	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/mcp"

	"go.uber.org/zap"
)

// Service validates, approves, runs, records and cancels delegations. Every decision is made here, server-side and
// model-agnostically; the delegate_task tool only forwards the model's proposal.
type Service struct {
	DB           *database.DB
	Config       func() config.DelegationConfig
	Channels     ChannelResolver
	Approver     Approver
	Runner       Runner
	Audit        *audit.Service
	EvidenceRoot string
	Logger       *zap.Logger
	// Brief builds the deterministic handover brief for the delegate (may be nil).
	Brief func(conversationID string, requester *database.Participant, target Target) string

	mu      sync.Mutex
	running map[string]context.CancelFunc
}

var (
	ErrNotFound       = errors.New("delegation not found")
	ErrNotCancellable = errors.New("delegation is not pending or running")
)

// Outcome is the result of one delegation proposal.
type Outcome struct {
	Delegation   *database.Delegation
	Status       string
	Code         string
	Message      string
	Contribution string
	Target       Target
}

func (s *Service) cfg() config.DelegationConfig {
	if s.Config == nil {
		return config.DelegationConfig{}
	}
	return s.Config()
}

// Cancel cancels a pending or running delegation. The caller checks that the user may do so (requester or admin).
func (s *Service) Cancel(id string) error {
	d, err := s.DB.GetDelegation(id)
	if err != nil {
		return ErrNotFound
	}
	if database.DelegationTerminal(d.Status) {
		return ErrNotCancellable
	}
	if !s.DB.FinishDelegation(id, database.DelegationCancelled, "", "", nil, 0) {
		return ErrNotCancellable
	}
	s.mu.Lock()
	cancel := s.running[id]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	d.Status = database.DelegationCancelled
	s.record("cancelled", "success", d, "delegation cancelled", nil)
	return nil
}

func (s *Service) register(id string, cancel context.CancelFunc) {
	s.mu.Lock()
	if s.running == nil {
		s.running = map[string]context.CancelFunc{}
	}
	s.running[id] = cancel
	s.mu.Unlock()
}

func (s *Service) unregister(id string) {
	s.mu.Lock()
	delete(s.running, id)
	s.mu.Unlock()
}

func (s *Service) record(action, result string, d *database.Delegation, msg string, extra map[string]interface{}) {
	if s.Audit == nil || d == nil {
		return
	}
	detail := map[string]interface{}{
		"conversationId": d.ConversationID, "environmentId": d.EnvironmentID, "delegationId": d.ID,
		"requestedByParticipantId": d.RequestedByParticipantID, "targetChannelId": d.TargetChannelID,
		"targetProvider": d.TargetProvider, "targetModel": d.TargetModel, "status": d.Status, "denialCode": d.DenialCode,
		"objective": truncate(d.Objective, 200), "evidenceRefs": len(d.EvidenceRefs),
	}
	for k, v := range extra {
		detail[k] = v
	}
	actor := "delegation"
	if d.RequestedByUserID != "" {
		actor = "user:" + d.RequestedByUserID
	}
	s.Audit.RecordSystem(audit.Entry{Category: "delegation", Action: "delegation." + action, Result: result, Actor: actor,
		ResourceType: "conversation", ResourceID: d.ConversationID, Message: msg, Detail: detail})
}

func eventPayload(d *database.Delegation) map[string]interface{} {
	return map[string]interface{}{
		"conversationId": d.ConversationID, "delegationId": d.ID, "targetChannelId": d.TargetChannelID,
		"targetChannelName": d.TargetChannelName, "targetModel": d.TargetModel, "targetProvider": d.TargetProvider,
		"objective": truncate(d.Objective, maxEventObjectiveChars), "status": d.Status, "costUsd": d.CostUSD,
		"denialCode": d.DenialCode, "requestedByMessageId": d.RequestedByMessageID, "resultMessageId": d.ResultMessageID,
		"tokens": d.Tokens,
	}
}

func emit(turn *Turn, eventType, message string, d *database.Delegation, extra map[string]interface{}) {
	if turn == nil || turn.Emit == nil || d == nil {
		return
	}
	data := eventPayload(d)
	for k, v := range extra {
		data[k] = v
	}
	turn.Emit(eventType, message, data)
}

// normalizeArgs trims and bounds the model-supplied arguments.
func normalizeArgs(a Args) (Args, *Denial) {
	a.Target = truncate(a.Target, maxRefChars)
	a.Objective = strings.TrimSpace(a.Objective)
	a.Reason = truncate(a.Reason, maxReasonChars)
	if a.Target == "" {
		return a, deny(CodeInvalidRequest, "target is required (a channel id or participant id)")
	}
	if a.Objective == "" {
		return a, deny(CodeInvalidRequest, "objective is required")
	}
	if len([]rune(a.Objective)) > maxObjectiveChars {
		return a, deny(CodeInvalidRequest, "objective must be at most %d characters", maxObjectiveChars)
	}
	seen := map[string]bool{}
	refs := make([]string, 0, len(a.EvidenceRefs))
	for _, r := range a.EvidenceRefs {
		r = truncate(r, maxRefChars)
		if r != "" && !seen[r] {
			seen[r] = true
			refs = append(refs, r)
		}
	}
	a.EvidenceRefs = refs
	exp := make([]string, 0, len(a.ExpectedOutput))
	for _, e := range a.ExpectedOutput {
		if e = truncate(e, maxExpectedOutputChars); e != "" && len(exp) < maxExpectedOutputs {
			exp = append(exp, e)
		}
	}
	a.ExpectedOutput = exp
	return a, nil
}

// Delegate handles one proposal from a running delegator. It blocks until the delegation reaches a terminal status
// (the approval wait and the delegate run are both bounded) and never returns nil.
func (s *Service) Delegate(ctx context.Context, args Args) *Outcome {
	cfg := s.cfg()
	turn, _ := TurnFromContext(ctx)
	convID := strings.TrimSpace(mcp.MCPConversationIDFromContext(ctx))
	principal, authed := authctx.PrincipalFromContext(ctx)
	if !cfg.IsEnabled() || s.DB == nil || convID == "" || !authed {
		return &Outcome{Status: database.DelegationDenied, Code: CodeNotPermitted, Message: "delegation is not available in this run"}
	}
	if len(args.Ignored) > 0 && s.Logger != nil {
		s.Logger.Warn("delegate_task: ignoring model-supplied arguments (limits and permissions come from server policy)", zap.Strings("ignored", args.Ignored))
	}
	args, bad := normalizeArgs(args)
	if bad != nil {
		return &Outcome{Status: database.DelegationDenied, Code: bad.Code, Message: bad.Message}
	}
	env, err := s.DB.ResolveEnvironmentForConversation(convID)
	if err != nil || env == nil {
		return &Outcome{Status: database.DelegationDenied, Code: CodeNotPermitted, Message: "this conversation is not attached to an environment"}
	}
	pid := strings.TrimSpace(mcp.MCPActingParticipantIDFromContext(ctx))
	turnKey, msgID := "", ""
	if turn != nil {
		turnKey, msgID = turn.Key, turn.MessageID
	}
	if turnKey == "" {
		turnKey = msgID
	}
	perTurn, perConv := 0, s.DB.CountDelegations(convID, "")
	if turnKey != "" {
		perTurn = s.DB.CountDelegations(convID, turnKey)
	}
	d := &database.Delegation{
		ConversationID: convID, EnvironmentID: env.ID, RequestedByParticipantID: pid, RequestedByMessageID: msgID,
		RequestedByUserID: principal.UserID, TargetChannelID: args.Target, Objective: args.Objective, TurnKey: turnKey,
		EvidenceRefs: args.EvidenceRefs, ExpectedOutput: args.ExpectedOutput, Status: database.DelegationPendingApproval,
	}
	if err := s.DB.CreateDelegation(d); err != nil {
		return &Outcome{Status: database.DelegationFailed, Code: CodeNotPermitted, Message: "the delegation could not be recorded"}
	}
	emit(turn, "delegation_requested", "delegation requested", d, nil)
	s.record("requested", "success", d, "delegation requested", map[string]interface{}{"reason": args.Reason})

	var requester *database.Participant
	var target Target
	denyWith := func(dn *Denial) *Outcome {
		s.DB.FinishDelegation(d.ID, database.DelegationDenied, dn.Code, "", nil, 0)
		d.Status, d.DenialCode = database.DelegationDenied, dn.Code
		s.record("denied", "failure", d, dn.Message, nil)
		emit(turn, "delegation_result", "delegation denied: "+dn.Code, d, nil)
		return &Outcome{Delegation: d, Status: d.Status, Code: dn.Code, Message: dn.Message, Target: target}
	}

	// Validation, in order.
	if IsDelegateRun(ctx) {
		return denyWith(deny(CodeDepthExceeded, "a delegate cannot delegate"))
	}
	if pid == "" || !s.DB.ParticipantInConversation(pid, convID) {
		return denyWith(deny(CodeNotPermitted, "the requester is not an active participant of this conversation"))
	}
	requester, _ = s.DB.GetParticipant(pid)
	if requester == nil || !principal.HasPermission("chat:write") {
		return denyWith(deny(CodeNotPermitted, "you are not permitted to delegate in this conversation"))
	}
	if perTurn >= cfg.PerTurn() {
		return denyWith(deny(CodeLimitExceeded, "at most %d delegations per turn", cfg.PerTurn()))
	}
	if perConv >= cfg.PerConversation() {
		return denyWith(deny(CodeLimitExceeded, "at most %d delegations per conversation", cfg.PerConversation()))
	}
	if len(args.EvidenceRefs) > maxEvidenceRefs {
		return denyWith(deny(CodeLimitExceeded, "at most %d evidence references", maxEvidenceRefs))
	}
	if s.Channels == nil {
		return denyWith(deny(CodeTargetUnknown, "no delegate channels are configured"))
	}
	t, dn := s.Channels.Resolve(ctx, principal, convID, args.Target)
	if dn != nil {
		return denyWith(dn)
	}
	target = *t
	d.TargetChannelID, d.TargetChannelName, d.TargetProvider, d.TargetModel = t.ChannelID, t.ChannelName, t.Provider, t.Model
	_ = s.DB.SetDelegationTarget(d.ID, t.ChannelID, t.ChannelName, t.Provider, t.Model, "", "")
	if t.ChannelID == requester.ChannelID && strings.EqualFold(t.Model, requester.Model) {
		return denyWith(deny(CodeNotPermitted, "a participant cannot delegate to itself"))
	}
	evidence, dn := s.resolveEvidence(env.ID, principal, args.EvidenceRefs)
	if dn != nil {
		return denyWith(dn)
	}
	budget, dn := s.budgetFor(env.ID, cfg)
	if dn != nil {
		return denyWith(dn)
	}
	_ = s.DB.SetDelegationBudget(d.ID, budget)
	perms := DelegatePermissions()
	same := sameProvider(requester.Provider, t.Provider)
	policy := cfg.Policy(same)
	digest := requestDigest(args.Objective, target, evidence, perms, s.baseBudget(env.ID, cfg), s.policyVersion(env.ID, cfg, policy))
	_ = s.DB.SetDelegationContext(d.ID, digest, "")
	d.RequestDigest = digest

	// Approval policy: cross-provider is data egress and asks by default.
	flowCtx, cancelFlow := context.WithCancel(ctx)
	defer cancelFlow()
	s.register(d.ID, cancelFlow)
	defer s.unregister(d.ID)

	approval := map[string]interface{}{"policy": policy, "sameProvider": same, "at": time.Now().UTC(), "requestDigest": digest}
	switch policy {
	case config.DelegationPolicyDeny:
		return denyWith(deny(CodeNotPermitted, "delegation policy denies delegation to %s", t.Provider))
	case config.DelegationPolicyAllow:
		approval["decision"], approval["by"] = "approve", "policy"
		_ = s.DB.SetDelegationApproval(d.ID, database.DelegationApproved, "", approval)
		d.Status = database.DelegationApproved
		s.record("approved", "success", d, "delegation approved by policy", map[string]interface{}{"policy": policy})
	default:
		if s.Approver == nil {
			return denyWith(deny(CodeApprovalDenied, "no approval mechanism is available"))
		}
		res := s.Approver.ApproveDelegation(flowCtx, ApprovalRequest{
			Delegation: d, Target: target, Requester: requester, SameProvider: same, Evidence: evidence,
			TimeoutSeconds: cfg.ApprovalTimeout(),
			OnPending: func(approvalID string) {
				_ = s.DB.SetDelegationApproval(d.ID, database.DelegationPendingApproval, approvalID, approval)
				d.ApprovalID = approvalID
				emit(turn, "delegation_pending_approval", "delegation awaits approval", d, map[string]interface{}{"approvalId": approvalID, "interruptId": approvalID, "sameProvider": same})
				s.record("pending_approval", "success", d, "delegation awaits human approval", map[string]interface{}{"approvalId": approvalID})
			},
		})
		approval["by"], approval["comment"], approval["approvalId"] = res.DecidedBy, truncate(res.Comment, 300), res.ApprovalID
		switch {
		case res.Cancelled || flowCtx.Err() != nil:
			return s.finishCancelled(d, turn, "")
		case res.TimedOut:
			approval["decision"] = "timeout"
			_ = s.DB.SetDelegationApproval(d.ID, database.DelegationPendingApproval, res.ApprovalID, approval)
			s.DB.FinishDelegation(d.ID, database.DelegationExpired, CodeApprovalTimeout, "", nil, 0)
			d.Status, d.DenialCode = database.DelegationExpired, CodeApprovalTimeout
			s.record("expired", "failure", d, "approval timed out", nil)
			emit(turn, "delegation_result", "delegation approval timed out", d, nil)
			return &Outcome{Delegation: d, Status: d.Status, Code: CodeApprovalTimeout, Message: "the approval request timed out; nothing was sent to the delegate", Target: target}
		case !res.Approved:
			approval["decision"] = "reject"
			_ = s.DB.SetDelegationApproval(d.ID, database.DelegationPendingApproval, res.ApprovalID, approval)
			return denyWith(deny(CodeApprovalDenied, "the user did not approve this delegation"))
		}
		approval["decision"] = "approve"
		_ = s.DB.SetDelegationApproval(d.ID, database.DelegationApproved, res.ApprovalID, approval)
		d.Status = database.DelegationApproved
		s.record("approved", "success", d, "delegation approved by user", map[string]interface{}{"approvalId": res.ApprovalID})
	}

	// An approval is valid only for the exact request that was shown: re-validate everything it covers now.
	if stale := s.staleReason(ctx, principal, convID, env.ID, args, perms, digest); stale != "" {
		approval["decision"] = "stale"
		_ = s.DB.SetDelegationApproval(d.ID, database.DelegationPendingApproval, d.ApprovalID, approval)
		return s.fail(d, turn, target, database.DelegationExpired, CodeApprovalStale, "the request changed after it was approved ("+stale+"); a new approval is required", "")
	}

	// Run.
	if !s.DB.MarkDelegationRunning(d.ID) {
		return s.finishCancelled(d, turn, "")
	}
	d.Status = database.DelegationRunning
	if s.Runner == nil {
		return s.fail(d, turn, target, database.DelegationFailed, CodeTargetUnavailable, "no delegate runner is available", "")
	}
	msg, part, err := s.DB.AddDelegateMessage(convID, d.ID, "", database.ParticipantInput{
		ChannelID: t.ChannelID, ChannelName: t.ChannelName, Provider: t.Provider, Model: t.Model,
	}, database.CompletionIncomplete, nil)
	if err != nil {
		return s.fail(d, turn, target, database.DelegationFailed, CodeTargetUnavailable, "the delegate message could not be created", "")
	}
	d.ResultMessageID, d.TargetParticipantID = msg.ID, part.ID
	_ = s.DB.SetDelegationTarget(d.ID, t.ChannelID, t.ChannelName, t.Provider, t.Model, part.ID, msg.ID)
	emit(turn, "delegation_started", "delegate started", d, nil)
	s.record("started", "success", d, "delegate run started", nil)

	brief := ""
	if s.Brief != nil {
		brief = s.Brief(convID, requester, target)
	}
	pkg := ContextPackage{Objective: args.Objective, Reason: args.Reason, ExpectedOutput: args.ExpectedOutput, Evidence: evidence,
		Brief: brief, Tools: ReadOnlyTools, Permissions: perms, Limits: budget}
	_ = s.DB.SetDelegationContext(d.ID, "", storedContext(pkg))
	runCtx, cancelRun := context.WithTimeout(flowCtx, time.Duration(budget.TimeoutSeconds)*time.Second)
	defer cancelRun()
	out := s.Runner.RunDelegate(runCtx, RunRequest{
		Delegation: d, Target: target, Requester: requester, MessageID: msg.ID, ParticipantID: part.ID, Budget: budget, Principal: principal, Brief: brief, Package: pkg,
		Projection: Projection{Objective: args.Objective, Reason: args.Reason, ExpectedOutput: args.ExpectedOutput, Evidence: evidence},
	})
	return s.conclude(d, turn, target, msg.ID, out, runCtx, flowCtx, budget)
}

// baseBudget is the delegation's limit block as set by config and environment policy alone (no live pool state), so
// it is stable enough to bind an approval to.
func (s *Service) baseBudget(envID string, cfg config.DelegationConfig) Budget {
	b := Budget{Tokens: cfg.Tokens(), USD: cfg.USD(), TimeoutSeconds: cfg.Timeout(), MaxIterations: cfg.Iterations()}
	if policy, err := s.DB.GetEnvironmentPolicy(envID); err == nil && policy != nil && policy.RunTokenBudget > 0 && policy.RunTokenBudget < b.Tokens {
		b.Tokens = policy.RunTokenBudget
	}
	return b
}

// budgetFor returns the effective limits: the base budget, lowered to what the environment's shared pool has left.
func (s *Service) budgetFor(envID string, cfg config.DelegationConfig) (Budget, *Denial) {
	b := s.baseBudget(envID, cfg)
	pool := s.DB.EnvironmentBudget(envID)
	if pool.Total > 0 {
		avail := pool.Available()
		if avail <= 0 {
			return b, deny(CodeBudgetExceeded, "the environment's shared token pool is exhausted")
		}
		if avail < b.Tokens {
			b.Tokens = avail
		}
	}
	return b, nil
}

func (s *Service) finishCancelled(d *database.Delegation, turn *Turn, messageID string) *Outcome {
	s.DB.FinishDelegation(d.ID, database.DelegationCancelled, "", messageID, nil, 0)
	if fresh, err := s.DB.GetDelegation(d.ID); err == nil {
		*d = *fresh
	}
	d.Status = database.DelegationCancelled
	s.record("cancelled", "success", d, "delegation cancelled", nil)
	emit(turn, "delegation_result", "delegation cancelled", d, nil)
	return &Outcome{Delegation: d, Status: d.Status, Message: "the delegation was cancelled", Target: Target{ChannelID: d.TargetChannelID, ChannelName: d.TargetChannelName, Provider: d.TargetProvider, Model: d.TargetModel}}
}

func (s *Service) fail(d *database.Delegation, turn *Turn, target Target, status, code, message, messageID string) *Outcome {
	s.DB.FinishDelegation(d.ID, status, code, messageID, nil, 0)
	d.Status, d.DenialCode = status, code
	s.record(status, "failure", d, message, nil)
	emit(turn, "delegation_result", "delegation "+status+": "+code, d, nil)
	return &Outcome{Delegation: d, Status: status, Code: code, Message: message, Target: target}
}

// conclude classifies the delegate run, records usage and cost under the delegate's channel/model (already
// attributed per call by the run), stores the outcome on the message and the row, and builds the tool result.
func (s *Service) conclude(d *database.Delegation, turn *Turn, target Target, msgID string, out RunOutput, runCtx, flowCtx context.Context, budget Budget) *Outcome {
	tokens, cost, _ := s.DB.DelegationUsage(msgID)
	finish := func(status, code, completion string, refusal *database.MessageRefusal, text, message string) *Outcome {
		changed := s.DB.FinishDelegation(d.ID, status, code, msgID, cost, tokens)
		if fresh, err := s.DB.GetDelegation(d.ID); err == nil {
			*d = *fresh
		}
		if !changed && d.Status == database.DelegationCancelled {
			// Cancelled while running: whatever the delegate produced is discarded.
			status, code, completion, refusal, text, message = database.DelegationCancelled, "", database.CompletionCancelled, nil, "", "the delegation was cancelled"
		}
		_ = s.DB.FinishDelegateMessage(msgID, text, completion, refusal)
		result := "success"
		if status != database.DelegationCompleted {
			result = "failure"
		}
		s.record(status, result, d, message, map[string]interface{}{"tokens": tokens, "costUsd": cost, "channelId": target.ChannelID})
		emit(turn, "delegation_result", "delegation "+status, d, nil)
		return &Outcome{Delegation: d, Status: d.Status, Code: code, Message: message, Contribution: text, Target: target}
	}
	switch {
	case out.Refusal != nil:
		// Recorded with its reason, returned as a FAILED contribution. Never retried elsewhere; the refusal text is
		// never stored as the model's own words.
		ref := database.NewMessageRefusal(out.Refusal.Category, out.Refusal.Explanation)
		return finish(database.DelegationRefused, CodeProviderRefusal, database.CompletionRefused, ref, "",
			"the delegate model refused this request"+refusalDetail(out.Refusal)+"; it was not retried on another provider")
	case flowCtx.Err() != nil:
		return finish(database.DelegationCancelled, "", database.CompletionCancelled, nil, "", "the delegation was cancelled")
	case runCtx.Err() != nil:
		return finish(database.DelegationFailed, CodeTimeout, database.CompletionFailed, nil, "", "the delegate did not finish within its time limit")
	case out.Err != nil:
		return finish(database.DelegationFailed, CodeTargetUnavailable, database.CompletionFailed, nil, "", "the delegate run failed")
	case strings.TrimSpace(out.Text) == "" && out.BudgetExhausted:
		return finish(database.DelegationFailed, CodeBudgetExceeded, database.CompletionFailed, nil, "", "the delegate exhausted its budget without a contribution")
	case strings.TrimSpace(out.Text) == "":
		return finish(database.DelegationFailed, CodeTargetUnavailable, database.CompletionFailed, nil, "", "the delegate returned no contribution")
	}
	msg := "contribution received; it is an UNVERIFIED claim, verify it against stored evidence before relying on it"
	if out.BudgetExhausted {
		msg = "contribution received but the delegate hit its budget, so it may be incomplete; it is an UNVERIFIED claim"
	}
	if budget.USD > 0 && cost != nil && *cost > budget.USD {
		msg += " (over the USD budget)"
	}
	return finish(database.DelegationCompleted, "", database.CompletionCompleted, nil, strings.TrimSpace(out.Text), msg)
}

func refusalDetail(r *Refusal) string {
	if r == nil || strings.TrimSpace(r.Category) == "" {
		return ""
	}
	return " (category: " + truncate(r.Category, 60) + ")"
}

// ToolPayload is the bounded JSON the delegator receives. Failed and refused delegations carry a code and a message,
// never the delegate's text.
func (o *Outcome) ToolPayload() map[string]interface{} {
	out := map[string]interface{}{"status": o.Status, "message": o.Message}
	if o.Code != "" {
		out["code"] = o.Code
	}
	if d := o.Delegation; d != nil {
		out["delegationId"] = d.ID
		out["tokens"] = d.Tokens
		out["costUsd"] = d.CostUSD
		if d.ResultMessageID != "" {
			out["resultMessageId"] = d.ResultMessageID
		}
	}
	if o.Target.ChannelID != "" {
		out["target"] = map[string]string{"channelId": o.Target.ChannelID, "channelName": o.Target.ChannelName, "model": o.Target.Model}
	}
	if o.Status == database.DelegationCompleted {
		out["unverified"] = true
		out["contribution"] = truncate(o.Contribution, maxResultChars)
		out["note"] = "Claims from another model: link real evidence (execution/evidence ids) before treating them as findings."
	}
	return out
}

// staleReason re-resolves target, evidence and policy and reports what changed since the digest was computed ("" =
// nothing changed).
func (s *Service) staleReason(ctx context.Context, p authctx.Principal, convID, envID string, args Args, perms Permissions, digest string) string {
	cfg := s.cfg()
	t, dn := s.Channels.Resolve(ctx, p, convID, args.Target)
	if dn != nil {
		return "target: " + dn.Code
	}
	ev, dn := s.resolveEvidence(envID, p, args.EvidenceRefs)
	if dn != nil {
		return "evidence: " + dn.Code
	}
	if _, dn := s.budgetFor(envID, cfg); dn != nil {
		return "limits: " + dn.Code
	}
	budget := s.baseBudget(envID, cfg)
	requester, _ := s.DB.GetParticipant(mcp.MCPActingParticipantIDFromContext(ctx))
	policy := cfg.Policy(requester != nil && sameProvider(requester.Provider, t.Provider))
	if requestDigest(args.Objective, *t, ev, perms, budget, s.policyVersion(envID, cfg, policy)) != digest {
		return "target, evidence, limits or policy"
	}
	return ""
}
