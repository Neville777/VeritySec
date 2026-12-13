package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/delegation"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"
	"veritysec/internal/multiagent"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

// SetDelegationEvidenceRoot sets the directory evidence is read from when a delegation projects it.
func (h *AgentHandler) SetDelegationEvidenceRoot(dir string) { h.delegationEvidenceRoot = dir }

// DelegationService returns the delegation service (created on first use). The channel resolver, the HITL approver and
// the delegate runner are implemented by this handler on top of the existing model-switch validators, HITL interrupts
// and single-agent runner.
func (h *AgentHandler) DelegationService() *delegation.Service {
	h.delegationOnce.Do(func() {
		h.delegationSvc = &delegation.Service{
			DB: h.db,
			Config: func() config.DelegationConfig {
				if h.config == nil {
					return config.DelegationConfig{}
				}
				return h.config.Delegation
			},
			Channels:     delegationChannels{h},
			Approver:     delegationApprover{h},
			Runner:       delegationRunner{h},
			Audit:        h.audit,
			EvidenceRoot: h.delegationEvidenceRoot,
			Logger:       h.logger,
			Brief: func(convID string, requester *database.Participant, t delegation.Target) string {
				if requester == nil {
					return ""
				}
				return h.buildHandoverBrief(convID, requester, database.ParticipantInput{
					ChannelID: t.ChannelID, ChannelName: t.ChannelName, Provider: t.Provider, Model: t.Model,
				}) + "\nYou are a DELEGATE of " + participantLabel(*requester) + ": answer only the delegated task below."
			},
		}
	})
	return h.delegationSvc
}

// delegationOwnsApproval reports whether the generic conversation tool HITL must stay silent for this call because
// another control is the single authoritative approver (see delegation.WhoAsks): the delegation service asks itself
// (policy ask), or the call will be refused without asking anyone. Anything undetermined falls through to the
// generic HITL, so a call is never silently auto-approved.
func (h *AgentHandler) delegationOwnsApproval(ctx context.Context, conversationID, toolName, arguments string) bool {
	if !strings.EqualFold(strings.TrimSpace(toolName), builtin.ToolDelegateTask) || h.hitlManager == nil {
		return false
	}
	var args map[string]interface{}
	if strings.TrimSpace(arguments) != "" {
		_ = json.Unmarshal([]byte(arguments), &args)
	}
	if strings.TrimSpace(mcp.MCPConversationIDFromContext(ctx)) == "" {
		ctx = mcp.WithMCPConversationID(ctx, conversationID)
	}
	owner := h.DelegationService().ApprovalOwner(ctx, args, h.hitlManager.NeedsToolApproval(conversationID, toolName))
	return owner.SuppressesConversationHITL()
}

// delegationTurn builds the per-run context the delegate_task tool needs: stream events (also recorded with the
// assistant message), the turn identity for the per-turn limit and the message the delegator is writing.
func (h *AgentHandler) delegationTurn(conversationID, assistantMessageID string, send func(eventType, message string, data interface{})) delegation.Turn {
	return delegation.Turn{
		Key:       assistantMessageID,
		MessageID: assistantMessageID,
		Emit: func(eventType, message string, data interface{}) {
			if send != nil {
				send(eventType, message, data)
			}
			if strings.TrimSpace(assistantMessageID) != "" && h.db != nil {
				if err := h.db.AddProcessDetail(assistantMessageID, conversationID, eventType, message, data); err != nil {
					h.logger.Warn("failed to save delegation process detail", zap.Error(err), zap.String("eventType", eventType))
				}
			}
		},
	}
}

// ---- channel resolution (model-switch validators) ----

type delegationChannels struct{ h *AgentHandler }

func (r delegationChannels) Resolve(ctx context.Context, p authctx.Principal, conversationID, target string) (*delegation.Target, *delegation.Denial) {
	h := r.h
	cat := h.channelCatalogOrDefault()
	id, participantID := strings.TrimSpace(target), ""
	if id == "" {
		return nil, &delegation.Denial{Code: delegation.CodeTargetUnknown, Message: "target is required"}
	}
	if h.db.ParticipantInConversation(id, conversationID) {
		if part, err := h.db.GetParticipant(id); err == nil && part != nil {
			participantID, id = part.ID, part.ChannelID
			if id == "" {
				return nil, &delegation.Denial{Code: delegation.CodeTargetUnknown, Message: "that participant has no channel to delegate to"}
			}
		}
	}
	tc, terr := cat.Lookup(id)
	if terr != nil {
		return nil, &delegation.Denial{Code: delegation.CodeTargetUnknown, Message: "no such AI channel or participant"}
	}
	session := security.Session{UserID: p.UserID, Username: p.Username, Permissions: p.Permissions, PermissionScopes: p.PermissionScopes, Scope: p.Scope}
	switch cat.BlockedReason(ctx, tc, session) {
	case "channel_not_permitted":
		return nil, &delegation.Denial{Code: delegation.CodeNotPermitted, Message: "you may not use that AI channel"}
	case "no_api_key":
		return nil, &delegation.Denial{Code: delegation.CodeTargetUnavailable, Message: "that AI channel has no API key available for you"}
	case "provider_policy_restricted":
		return nil, &delegation.Denial{Code: delegation.CodeTargetUnavailable, Message: "that AI channel was recently verified as policy restricted"}
	}
	if overall, _, _, _ := cat.Readiness(ctx, tc); overall == "unavailable" {
		return nil, &delegation.Denial{Code: delegation.CodeTargetUnavailable, Message: "that AI channel was recently verified as unavailable"}
	}
	return &delegation.Target{ChannelID: tc.ID, ChannelName: tc.Name, Provider: tc.Provider, Model: tc.Model, ParticipantID: participantID}, nil
}

// ---- approval (HITL interrupts) ----

type delegationApprover struct{ h *AgentHandler }

// ApproveDelegation reuses the HITL interrupt mechanism (the same pending interrupt, decision endpoint and inline
// approval card as a tool call) but, unlike a tool call, it is ALWAYS asked of a human and never inherits the
// conversation's HITL on/off switch or tool allowlist: a delegation is data egress, not a tool.
func (a delegationApprover) ApproveDelegation(ctx context.Context, req delegation.ApprovalRequest) delegation.ApprovalResult {
	h := a.h
	d := req.Delegation
	if h.hitlManager == nil || h.db == nil {
		return delegation.ApprovalResult{Comment: "no approval mechanism available"}
	}
	turn, _ := delegation.TurnFromContext(ctx)
	emitEvent := func(eventType, message string, data map[string]interface{}) {
		if turn != nil && turn.Emit != nil {
			turn.Emit(eventType, message, enrichProgressEventData(data, d.ConversationID, d.RequestedByMessageID))
		}
	}
	args := map[string]interface{}{
		"target": d.TargetChannelID, "objective": d.Objective, "evidence_refs": d.EvidenceRefs, "expected_output": d.ExpectedOutput,
	}
	argsJSON, _ := json.Marshal(args)
	egress := delegation.EgressNotice(req)
	timeout := time.Duration(req.TimeoutSeconds) * time.Second
	createdAt := time.Now().UTC()
	payload := map[string]interface{}{
		"toolName": "delegate_task", "arguments": string(argsJSON), "argumentsObj": args, "source": "delegation", "toolCallId": "",
		"kind": "delegation", "delegationId": d.ID, "targetChannelId": req.Target.ChannelID, "targetChannelName": req.Target.ChannelName,
		"targetProvider": req.Target.Provider, "targetModel": req.Target.Model, "sameProvider": req.SameProvider,
		"dataEgress": !req.SameProvider, "egressNotice": egress, "evidenceItems": len(req.Evidence), "evidenceRefs": d.EvidenceRefs,
		"hitlApproval": map[string]interface{}{"createdAt": createdAt, "timeoutSeconds": req.TimeoutSeconds, "expiresAt": createdAt.Add(timeout)},
	}
	h.enrichHitlApprovalPayload(d.ConversationID, d.RequestedByMessageID, payload)
	payloadRaw, _ := json.Marshal(payload)
	p, err := h.hitlManager.createPendingInterruptNoConfig(d.ConversationID, d.RequestedByMessageID, "delegate_task", string(payloadRaw))
	if err != nil {
		h.logger.Warn("failed to create delegation approval", zap.Error(err))
		return delegation.ApprovalResult{Comment: "approval could not be created"}
	}
	if req.OnPending != nil {
		req.OnPending(p.InterruptID)
	}
	emitEvent("hitl_interrupt", "human-in-the-loop approval triggered", map[string]interface{}{
		"conversationId": d.ConversationID, "interruptId": p.InterruptID, "mode": p.Mode, "toolName": "delegate_task", "toolCallId": "",
		"reviewer": "human", "status": "pending", "createdAt": createdAt, "timeoutSeconds": req.TimeoutSeconds,
		"expiresAt": createdAt.Add(timeout), "payload": payload,
	})
	dec, werr := h.hitlManager.waitDecision(ctx, p, timeout)
	res := delegation.ApprovalResult{ApprovalID: p.InterruptID, DecidedBy: "human", Comment: dec.Comment}
	switch {
	case werr != nil:
		res.Cancelled = true
	case dec.Decision == "reject" && strings.Contains(strings.ToLower(dec.Comment), "timeout"):
		res.TimedOut, res.DecidedBy = true, "system"
		emitEvent("hitl_rejected", "Approval timed out; the delegation was rejected for safety", map[string]interface{}{
			"conversationId": d.ConversationID, "interruptId": p.InterruptID, "toolName": "delegate_task", "mode": p.Mode,
			"status": "timeout", "decision": "reject", "comment": dec.Comment, "decidedBy": "system", "reviewer": "human"})
	case dec.Decision == "reject":
		emitEvent("hitl_rejected", "Human rejected this delegation", map[string]interface{}{
			"conversationId": d.ConversationID, "interruptId": p.InterruptID, "toolName": "delegate_task", "mode": p.Mode,
			"status": "decided", "decision": "reject", "comment": dec.Comment, "decidedBy": "human", "reviewer": "human"})
	default:
		res.Approved = true
		emitEvent("hitl_resumed", "Human confirmation approved; continuing execution", map[string]interface{}{
			"conversationId": d.ConversationID, "interruptId": p.InterruptID, "toolName": "delegate_task", "mode": p.Mode,
			"decision": "approve", "comment": dec.Comment, "reviewer": "human"})
	}
	return res
}

// createPendingInterruptNoConfig registers a pending human interrupt like CreatePendingInterrupt, without switching
// HITL on for the whole conversation (a delegation approval must not change how ordinary tool calls are handled).
func (m *HITLManager) createPendingInterruptNoConfig(conversationID, assistantMessageID, toolName, payload string) (*pendingInterrupt, error) {
	id := "hitl_" + strings.ReplaceAll(uuid.New().String(), "-", "")
	if _, err := m.db.Exec(`INSERT INTO hitl_interrupts
		(id, conversation_id, message_id, mode, tool_name, tool_call_id, payload, status, reviewer, created_at)
		VALUES (?, ?, ?, 'approval', ?, '', ?, 'pending', 'human', ?)`,
		id, conversationID, assistantMessageID, toolName, payload, time.Now()); err != nil {
		return nil, err
	}
	p := &pendingInterrupt{ConversationID: conversationID, InterruptID: id, Mode: "approval", ToolName: toolName, decideCh: make(chan hitlDecision, 1)}
	m.mu.Lock()
	m.pending[id] = p
	m.mu.Unlock()
	return p, nil
}

// ---- the delegate run ----

type delegationRunner struct{ h *AgentHandler }

// RunDelegate runs the bounded, read-only delegate on the target channel with the existing single-agent runner.
// It gets a task-scoped system prompt, the read-only tool allowlist, a context projection instead of the history,
// its own participant (model calls are attributed to its message), no framework file tools, no model failover to
// another provider and the delegation's token cap. A typed refusal is returned, never retried.
func (r delegationRunner) RunDelegate(ctx context.Context, req delegation.RunRequest) delegation.RunOutput {
	h := r.h
	runCfg, _, err := h.configForAIChannel(req.Target.ChannelID)
	if err != nil {
		return delegation.RunOutput{Err: err}
	}
	// The approval was given for this exact provider and model: if the channel was reconfigured since, nothing is sent.
	if !strings.EqualFold(strings.TrimSpace(runCfg.OpenAI.Provider), strings.TrimSpace(req.Target.Provider)) ||
		!strings.EqualFold(strings.TrimSpace(runCfg.OpenAI.Model), strings.TrimSpace(req.Target.Model)) {
		return delegation.RunOutput{Err: errors.New("the delegate channel was reconfigured after the delegation was approved")}
	}
	h.applyBYOKOverrideForUser(runCfg, req.Principal.UserID)
	runCfg.Agent.MaxIterations = req.Budget.MaxIterations
	tokenCap := req.Budget.Tokens
	if req.Budget.USD > 0 {
		// Reuse the configured pricing to turn the USD budget into a conservative token cap enforced by the run's
		// token guard; the real per-call cost is recorded by the usage sink under the delegate's model.
		if pr, _, found := runCfg.AI.LookupPricing(runCfg.OpenAI.Model); found && pr.Priced() && !pr.Free {
			rate := pr.InputUSDPerMillion
			if pr.OutputUSDPerMillion > rate {
				rate = pr.OutputUSDPerMillion
			}
			if rate > 0 {
				if c := int(req.Budget.USD * 1e6 / rate); c > 0 && c < tokenCap {
					tokenCap = c
				}
			}
		}
	}
	ma := runCfg.MultiAgent
	ma.EinoMiddleware.ModelFailoverChannels = nil // never route a delegation (or its refusal) to yet another provider

	ctx = multiagent.WithRunTokenCap(ctx, tokenCap)
	ctx = mcp.WithMCPParticipantID(ctx, req.ParticipantID)
	ctx = multiagent.WithRunAttribution(ctx, &multiagent.RunAttribution{MessageID: req.MessageID})
	ctx = multiagent.WithRoleProfile(ctx, multiagent.RoleProfile{SystemPrompt: delegation.SystemPrompt, DisableFrameworkTools: true})
	ctx = delegation.WithTurn(ctx, delegation.Turn{IsDelegate: true})
	// The delegate must not bind itself to the conversation's cancel/interrupt channels (those belong to the delegator's run).
	ctx = multiagent.WithAgentRuntimeCancelRegistrar(ctx, func(func(error) bool) func() { return func() {} })
	ctx = multiagent.WithAgentTurnLoopInterruptRegistrar(ctx, func(func(string) bool) func() { return func() {} })

	res, runErr := multiagent.RunEinoSingleChatModelAgent(ctx, runCfg, &ma, h.agent, h.db, h.logger,
		req.Delegation.ConversationID, h.conversationProjectID(req.Delegation.ConversationID),
		delegation.ComposeUserMessage(req.Projection), nil, delegation.ReadOnlyTools,
		func(string, string, interface{}) {}, nil, req.Brief)
	if ref, refused := multiagent.ProviderRefusal(runErr); refused {
		return delegation.RunOutput{Refusal: &delegation.Refusal{Category: ref.Category, Explanation: ref.Explanation}}
	}
	if runErr != nil {
		return delegation.RunOutput{Err: runErr}
	}
	text, stopped := multiagent.DelegateResponseText(res)
	return delegation.RunOutput{Text: text, BudgetExhausted: stopped}
}

// ---- REST ----

// GetConversationDelegations GET /api/conversations/:id/delegations. Route access is enforced by the RBAC middleware
// like every /conversations/:id route.
func (h *ConversationHandler) GetConversationDelegations(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if ok, err := h.db.ConversationExists(id); err != nil || !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "conversation not found"})
		return
	}
	rows, err := h.db.ListDelegations(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list delegations"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"delegations": rows})
}

// CancelDelegation POST /api/delegations/:id/cancel. Only the requester (the user whose turn asked for it) or an
// administrator (scope "all") may cancel a pending or running delegation.
func (h *AgentHandler) CancelDelegation(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	d, err := h.db.GetDelegation(strings.TrimSpace(c.Param("id")))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "delegation not found"})
		return
	}
	if session.UserID != d.RequestedByUserID && session.Scope != database.RBACScopeAll {
		c.JSON(http.StatusForbidden, gin.H{"error": "only the requester or an administrator can cancel a delegation"})
		return
	}
	switch err := h.DelegationService().Cancel(d.ID, database.CancelReasonUser); {
	case errors.Is(err, delegation.ErrNotCancellable):
		c.JSON(http.StatusConflict, gin.H{"error": "delegation is not pending or running", "status": d.Status})
		return
	case err != nil:
		c.JSON(http.StatusNotFound, gin.H{"error": "delegation not found"})
		return
	}
	// A pending approval is withdrawn together with the delegation.
	if d.ApprovalID != "" && h.hitlManager != nil {
		h.hitlManager.mu.Lock()
		if p, ok := h.hitlManager.pending[d.ApprovalID]; ok {
			select {
			case p.decideCh <- hitlDecision{Decision: "reject", Comment: "delegation cancelled"}:
			default:
			}
		}
		h.hitlManager.mu.Unlock()
	}
	fresh, _ := h.db.GetDelegation(d.ID)
	c.JSON(http.StatusOK, gin.H{"ok": true, "delegation": fresh})
}

// GetDelegation GET /api/delegations/:id: the row, the context package that was actually sent to the delegate (secrets
// redacted, size capped), the contribution and the delegate's own usage and cost. Conversation access is enforced by
// the RBAC middleware like every /delegations/:id route.
func (h *AgentHandler) GetDelegation(c *gin.Context) {
	d, err := h.db.GetDelegation(strings.TrimSpace(c.Param("id")))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "delegation not found"})
		return
	}
	var pkg interface{}
	if d.ContextJSON != "" {
		var raw json.RawMessage
		if json.Unmarshal([]byte(d.ContextJSON), &raw) == nil {
			pkg = raw
		}
	}
	// A result that arrived after the delegation stopped running (never a contribution): redacted, capped, for
	// inspection behind the same conversation access check as the rest of this response.
	var lateResult interface{}
	if d.LateResultJSON != "" {
		var raw json.RawMessage
		if json.Unmarshal([]byte(d.LateResultJSON), &raw) == nil {
			lateResult = raw
		}
	}
	contribution := ""
	if d.ResultMessageID != "" && d.Status == database.DelegationCompleted {
		_ = h.db.QueryRow(`SELECT content FROM messages WHERE id = ?`, d.ResultMessageID).Scan(&contribution)
	}
	tokens, cost, calls := h.db.DelegationUsage(d.ResultMessageID)
	c.JSON(http.StatusOK, gin.H{
		"delegation": d, "context": pkg, "lateResult": lateResult, "contribution": contribution, "unverified": d.Status == database.DelegationCompleted,
		"usage": gin.H{"calls": calls, "tokens": tokens, "costUsd": cost, "channelId": d.TargetChannelID, "model": d.TargetModel},
	})
}
