package delegation

import (
	"context"
	"strings"

	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"
)

// Asker names the ONE control that asks a human before a delegate_task call proceeds.
//
// Three controls can see the same call: the environment (is the tool permitted at all, and may it be held for an
// environment approval), the delegation service (its own HITL approval of the data transfer) and the conversation's
// generic tool-call HITL. The rule is: the environment decides whether delegation is PERMITTED; the delegation
// approval is the single authoritative approval of the data transfer; the generic controls only ask when nothing else
// will, so a human is prompted exactly once (or not at all when the policy allows and nothing else applies).
type Asker string

const (
	// AskNobody: no human is prompted (denied by environment or delegation policy, or allowed with no other control).
	AskNobody Asker = "none"
	// AskDelegation: the delegation service asks (policy ask). The generic tool HITL and the environment approval
	// hold stay silent.
	AskDelegation Asker = "delegation"
	// AskConversation: delegation policy allows without asking, and the conversation's tool HITL applies once.
	AskConversation Asker = "conversation"
	// AskEnvironmentHold: delegation policy allows without asking, and the environment requires an approval for
	// tool calls (a durable approval bound to the arguments); it is the single gate.
	AskEnvironmentHold Asker = "environment_hold"
	// AskUndetermined: the decision could not be made (target unresolved, store error). Nothing is suppressed: the
	// generic controls apply exactly as for any other tool (fail closed).
	AskUndetermined Asker = "undetermined"
)

// Prompts is the number of human prompts the decision stands for (0 or 1).
func (a Asker) Prompts() int {
	switch a {
	case AskDelegation, AskConversation, AskEnvironmentHold, AskUndetermined:
		return 1
	}
	return 0
}

// SuppressesConversationHITL reports whether the conversation's generic tool HITL must not prompt for this call.
func (a Asker) SuppressesConversationHITL() bool {
	return a == AskNobody || a == AskDelegation || a == AskEnvironmentHold
}

// SuppressesEnvironmentHold reports whether the environment approval hold must not hold this call.
func (a Asker) SuppressesEnvironmentHold() bool {
	return a == AskNobody || a == AskDelegation || a == AskConversation
}

// ApprovalInputs are the facts WhoAsks decides on.
type ApprovalInputs struct {
	// ToolPermitted: the environment's capability state and allowlist permit delegate_task (an empty allowlist does).
	ToolPermitted bool
	// Enabled: delegation is enabled by configuration.
	Enabled bool
	// Policy is the resolved delegation policy for this target (config.DelegationPolicy*).
	Policy string
	// ConversationHITL: the conversation's tool HITL would prompt for delegate_task.
	ConversationHITL bool
	// EnvironmentHold: the environment requires an approval hold for non-metadata tool calls.
	EnvironmentHold bool
}

// WhoAsks is the single decision point of who prompts a human for a delegate_task call.
//
//   - not permitted by the environment, delegation disabled, or policy deny -> nobody (the call is refused; a refused
//     call never prompts);
//   - policy ask -> the delegation service, and only it;
//   - policy allow -> the environment hold if the environment requires one, else the conversation HITL if it is on,
//     else nobody. Exactly one of them, never two, never silently none when one applies.
func WhoAsks(in ApprovalInputs) Asker {
	if !in.ToolPermitted || !in.Enabled {
		return AskNobody
	}
	switch in.Policy {
	case config.DelegationPolicyDeny:
		return AskNobody
	case config.DelegationPolicyAllow:
		switch {
		case in.EnvironmentHold:
			return AskEnvironmentHold
		case in.ConversationHITL:
			return AskConversation
		}
		return AskNobody
	default:
		return AskDelegation
	}
}

// ApprovalOwner resolves the inputs for a concrete delegate_task call (its tool arguments) and decides who asks.
// conversationHITL says whether the conversation's tool HITL would prompt for delegate_task. Anything that cannot be
// determined yields AskUndetermined, which suppresses nothing.
func (s *Service) ApprovalOwner(ctx context.Context, args map[string]interface{}, conversationHITL bool) Asker {
	if s == nil || s.DB == nil || s.Channels == nil {
		return AskUndetermined
	}
	cfg := s.cfg()
	convID := strings.TrimSpace(mcp.MCPConversationIDFromContext(ctx))
	principal, authed := authctx.PrincipalFromContext(ctx)
	if convID == "" || !authed {
		return AskUndetermined
	}
	env, err := s.DB.ResolveEnvironmentForConversation(convID)
	if err != nil || env == nil {
		return AskUndetermined
	}
	permitted, _ := s.DB.EnvironmentToolAllowed(env.ID, builtin.ToolDelegateTask)
	if !permitted || !cfg.IsEnabled() {
		return AskNobody
	}
	a := ParseArgs(args)
	t, dn := s.Channels.Resolve(ctx, principal, convID, strings.TrimSpace(a.Target))
	if dn != nil {
		// The service will deny this call without asking anybody.
		return AskNobody
	}
	requester, _ := s.DB.GetParticipant(strings.TrimSpace(mcp.MCPActingParticipantIDFromContext(ctx)))
	if requester == nil {
		return AskNobody
	}
	hold := false
	if p, perr := s.DB.GetEnvironmentPolicy(env.ID); perr == nil && p != nil {
		hold = strings.EqualFold(p.ApprovalMode, database.EnvironmentApprovalRequired)
	} else {
		return AskUndetermined
	}
	return WhoAsks(ApprovalInputs{
		ToolPermitted: true, Enabled: true, Policy: cfg.Policy(sameProvider(requester.Provider, t.Provider)),
		ConversationHITL: conversationHITL, EnvironmentHold: hold,
	})
}
