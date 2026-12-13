// Package escalation holds the pure server-side decision for moving a conversation from
// the "light" phase to the "investigation" phase.
//
// The model only PROPOSES an investigation (start_investigation tool, or the user presses
// "Start investigation"); every grant is decided here, on the server, in a fixed order:
//
//  1. validate the request (reason present, conversation exists, still light)
//  2. check the caller's permissions and access to the conversation
//  3. resolve the environment (existing helper; see below) and check access to it
//  4. pick the channel's investigation role and verify it exists and is enabled
//  5. consult the model-readiness CACHE; a fresh policy_restricted verdict refuses
//  6. atomically persist phase=investigation + role, then write ONE audit event
//
// Environment convention: a conversation always works inside an environment. We reuse
// database.ResolveEnvironmentForConversation, which returns the active attachment, else
// the bound project's shared environment, else auto-provisions an independent
// environment owned by the conversation's owner and attaches it. So a light conversation
// with no environment yet gets one at escalation time (the same thing the chat page does
// via GET /api/conversations/:id/environment); an archived environment refuses.
//
// Step 2 runs before step 3 deliberately: an unauthorized caller must not cause an
// environment to be provisioned as a side effect.
package escalation

import (
	"context"
	"strings"

	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/modelready"
)

// Refusal reasons (Decision.Reason). Success reasons are ReasonEscalated and
// ReasonAlreadyInvestigation.
const (
	ReasonEscalated                = "escalated"
	ReasonAlreadyInvestigation     = "already_investigation"
	ReasonInvalidRequest           = "invalid_request"
	ReasonConversationNotFound     = "conversation_not_found"
	ReasonUnauthorized             = "unauthorized"
	ReasonEnvironmentUnavailable   = "environment_unavailable"
	ReasonEnvironmentForbidden     = "environment_forbidden"
	ReasonRoleMissing              = "investigation_role_missing"
	ReasonRoleDisabled             = "investigation_role_disabled"
	ReasonProviderPolicyRestricted = "provider_policy_restricted"
	ReasonPersistenceFailed        = "persistence_failed"
)

// Permissions required to start an investigation (same pair the run endpoints require).
const (
	PermAgentExecute = "agent:execute"
	PermChatWrite    = "chat:write"
)

// Store is the slice of *database.DB the Escalator needs.
type Store interface {
	GetConversation(id string) (*database.Conversation, error)
	ResolveEnvironmentForConversation(conversationID string) (*database.Environment, error)
	UserCanAccessResource(userID, scope, resourceType, resourceID string) bool
	EnvironmentAccessibleBy(environmentID, userID, scope string) bool
	PromoteConversationToInvestigation(id, roleName string) (changed bool, err error)
}

// Roles answers whether a role exists and is enabled.
type Roles interface {
	RoleStatus(name string) (exists, enabled bool)
}

// ProviderGate reports a FRESH cached provider verdict for the channel+orchestration.
// Implementations must never contact the provider.
type ProviderGate interface {
	CachedVerdict(ctx context.Context, channel, orchestration, role string) (status modelready.Status, found bool)
}

// Event is an audit record. Result is "success" or "failure".
type Event struct {
	Action         string
	Result         string
	Actor          string
	ConversationID string
	Message        string
	Detail         map[string]interface{}
}

// Auditor records escalation events.
type Auditor interface{ Record(Event) }

// Request is one escalation proposal.
type Request struct {
	ConversationID string
	Reason         string // why the investigation is needed (required)
	TargetSummary  string // optional
	Channel        string // AI channel of the turn; empty = default channel
	Orchestration  string // defaults to "single"
	Source         string // "tool" (model proposed) | "user" (button); audit only
	Principal      authctx.Principal
}

// Environment identifies the resolved environment in a Decision.
type Environment struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	ProjectID string `json:"projectId,omitempty"`
}

// Decision is the structured outcome. Every refusal has Allowed=false and a Reason.
type Decision struct {
	Allowed     bool         `json:"allowed"`
	Reason      string       `json:"reason"`
	Detail      string       `json:"detail,omitempty"`
	Role        string       `json:"role,omitempty"`
	Phase       string       `json:"phase,omitempty"` // the conversation's phase after this decision
	Environment *Environment `json:"environment,omitempty"`
	// Changed is true only when this call performed the light->investigation transition.
	Changed bool `json:"changed"`
}

// EnvironmentInitializer is called after a successful escalation to ensure the
// environment has an effective policy, a durable objective and an initial work
// item. Implementations must be idempotent.
type EnvironmentInitializer interface {
	InitializeForInvestigation(ctx context.Context, environmentID, conversationID, reason, actor string) error
}

// Escalator decides escalations.
type Escalator struct {
	Store Store
	Roles Roles
	Gate  ProviderGate             // optional; nil = no provider information, never blocks
	Audit Auditor                  // optional
	Init  EnvironmentInitializer   // optional; nil = skip initialization
	// InvestigationRole resolves the channel's investigation_role (config.AIConfig.ChannelInvestigationRole).
	InvestigationRole func(channel string) string
}

// Decide runs the ordered checks. It never returns an error: failures are Decisions.
func (e *Escalator) Decide(ctx context.Context, req Request) Decision {
	convID := strings.TrimSpace(req.ConversationID)
	reason := strings.TrimSpace(req.Reason)
	if convID == "" || reason == "" {
		return Decision{Reason: ReasonInvalidRequest, Detail: "conversation and a non-empty reason are required"}
	}
	if e == nil || e.Store == nil || e.Roles == nil || e.InvestigationRole == nil {
		return Decision{Reason: ReasonPersistenceFailed, Detail: "escalator is not configured"}
	}
	p := req.Principal
	refuse := func(d Decision) Decision {
		e.audit(req, "start_investigation_refused", "failure", d, nil)
		return d
	}

	// (2a) caller permissions: no information about the conversation is used yet.
	if strings.TrimSpace(p.UserID) == "" || !p.HasPermission(PermAgentExecute) || !p.HasPermission(PermChatWrite) {
		return refuse(Decision{Reason: ReasonUnauthorized, Detail: "requires " + PermAgentExecute + " and " + PermChatWrite})
	}
	conv, err := e.Store.GetConversation(convID)
	if err != nil || conv == nil {
		if err != nil && !strings.Contains(err.Error(), "not found") {
			return refuse(Decision{Reason: ReasonPersistenceFailed, Detail: "cannot read conversation"})
		}
		return Decision{Reason: ReasonConversationNotFound}
	}
	scope := p.ScopeFor(PermChatWrite)
	if !e.Store.UserCanAccessResource(p.UserID, scope, "conversation", convID) {
		return refuse(Decision{Reason: ReasonUnauthorized, Detail: "no access to this conversation"})
	}

	// (1b) idempotent: already investigating is a success that changes nothing.
	// Still trigger initialization — the conversation may have been created
	// directly in investigation phase and never gone through the escalation path.
	if database.NormalizeAgentPhase(conv.AgentPhase) == database.AgentPhaseInvestigation {
		if e.Init != nil {
			env, envErr := e.Store.ResolveEnvironmentForConversation(convID)
			if envErr == nil && env != nil {
				if initErr := e.Init.InitializeForInvestigation(ctx, env.ID, convID, reason, p.UserID); initErr != nil {
					e.audit(req, "environment_init_failed", "failure",
						Decision{Environment: &Environment{ID: env.ID}},
						map[string]interface{}{"error": initErr.Error()})
				}
			}
		}
		return Decision{Allowed: true, Reason: ReasonAlreadyInvestigation, Role: conv.RoleName, Phase: database.AgentPhaseInvestigation}
	}

	// (3) environment.
	env, err := e.Store.ResolveEnvironmentForConversation(convID)
	if err != nil || env == nil {
		return refuse(Decision{Reason: ReasonEnvironmentUnavailable, Detail: "cannot resolve an environment for this conversation"})
	}
	denv := &Environment{ID: env.ID, Name: env.Name, ProjectID: env.ProjectID}
	if strings.EqualFold(env.Status, "archived") {
		return refuse(Decision{Reason: ReasonEnvironmentUnavailable, Detail: "the environment is archived", Environment: denv})
	}
	if !e.Store.EnvironmentAccessibleBy(env.ID, p.UserID, scope) {
		return refuse(Decision{Reason: ReasonEnvironmentForbidden, Detail: "no access to the conversation's environment", Environment: denv})
	}

	// (4) permitted agent profile.
	role := strings.TrimSpace(e.InvestigationRole(req.Channel))
	if role == "" {
		role = "default"
	}
	exists, enabled := e.Roles.RoleStatus(role)
	if !exists {
		return refuse(Decision{Reason: ReasonRoleMissing, Detail: "investigation role " + role + " does not exist", Role: role, Environment: denv})
	}
	if !enabled {
		return refuse(Decision{Reason: ReasonRoleDisabled, Detail: "investigation role " + role + " is disabled", Role: role, Environment: denv})
	}

	// (5) provider compatibility: cached verdict only; never triggers a check.
	if e.Gate != nil {
		orch := strings.TrimSpace(req.Orchestration)
		if orch == "" {
			orch = "single"
		}
		if status, found := e.Gate.CachedVerdict(ctx, req.Channel, orch, role); found && status == modelready.StatusPolicyRestricted {
			return refuse(Decision{Reason: ReasonProviderPolicyRestricted, Role: role, Environment: denv,
				Detail: "the model provider refused this workload; the investigation was not started. Choose a different channel/model, then retry"})
		}
	}

	// (6) atomic persist + single audit event.
	changed, err := e.Store.PromoteConversationToInvestigation(convID, role)
	if err != nil {
		return refuse(Decision{Reason: ReasonPersistenceFailed, Detail: "could not persist the new phase", Role: role, Environment: denv})
	}
	if !changed { // lost a race: someone else escalated first
		cur, _ := e.Store.GetConversation(convID)
		d := Decision{Allowed: true, Reason: ReasonAlreadyInvestigation, Phase: database.AgentPhaseInvestigation, Environment: denv}
		if cur != nil {
			d.Role = cur.RoleName
		}
		return d
	}
	d := Decision{Allowed: true, Reason: ReasonEscalated, Role: role, Phase: database.AgentPhaseInvestigation, Environment: denv, Changed: true}
	e.audit(req, "start_investigation", "success", d, map[string]interface{}{"reason": truncate(reason, 500), "target_summary": truncate(strings.TrimSpace(req.TargetSummary), 500)})

	if e.Init != nil {
		if err := e.Init.InitializeForInvestigation(ctx, env.ID, convID, reason, p.UserID); err != nil {
			e.audit(req, "environment_init_failed", "failure", d, map[string]interface{}{"error": err.Error()})
		}
	}

	return d
}

func (e *Escalator) audit(req Request, action, result string, d Decision, extra map[string]interface{}) {
	if e.Audit == nil {
		return
	}
	detail := map[string]interface{}{"reason_code": d.Reason, "role": d.Role, "source": req.Source, "channel": req.Channel}
	if d.Environment != nil {
		detail["environment_id"] = d.Environment.ID
	}
	for k, v := range extra {
		detail[k] = v
	}
	e.Audit.Record(Event{Action: action, Result: result, Actor: strings.TrimSpace(req.Principal.Username), ConversationID: req.ConversationID,
		Message: "light conversation -> investigation: " + d.Reason, Detail: detail})
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// InitialPhase resolves how a NEW conversation on the channel starts. A channel with a
// default_role starts light with that role; any other channel returns ("", investigation)
// so behaviour is exactly as before. The result must be persisted at creation and never
// recomputed for an existing conversation.
func InitialPhase(ai config.AIConfig, channel string) (role, phase string) {
	if r, ok := ai.ChannelDefaultRole(channel); ok {
		return r, database.AgentPhaseLight
	}
	return "", database.AgentPhaseInvestigation
}
