// Package delegation implements selective delegation between AI participants of one conversation.
//
// The Environment owns the delegation; the model only PROPOSES it through the delegate_task tool. The Service
// validates the proposal, applies the approval policy (a delegation to another provider is data egress and asks a
// human by default), runs a bounded read-only delegate and stores the answer as an UNVERIFIED claim. Authorization,
// scope, tool allowlists and policies stay server-side and model-agnostic: a delegate never receives a capability
// its delegator would not have, and by default gets far less.
package delegation

import (
	"context"
	"fmt"
	"strings"

	"veritysec/internal/authctx"
	"veritysec/internal/database"
)

// Denial / failure codes (the row's denial_code and the tool result's code).
const (
	CodeNotPermitted         = "delegation_not_permitted"
	CodeTargetUnknown        = "target_unknown"
	CodeTargetUnavailable    = "target_unavailable"
	CodeBudgetExceeded       = "budget_exceeded"
	CodeDepthExceeded        = "depth_exceeded"
	CodeLimitExceeded        = "limit_exceeded"
	CodeEvidenceNotInEnv     = "evidence_not_in_environment"
	CodeApprovalDenied       = "approval_denied"
	CodeApprovalTimeout      = "approval_timeout"
	CodeApprovalStale        = "approval_stale" // additive: the request changed after it was approved
	CodeProviderRefusal      = "provider_refusal"
	CodeTimeout              = "timeout"
	CodeInvalidRequest       = "invalid_request" // additive: malformed tool arguments (no row is created)
	maxObjectiveChars        = 2000
	maxEvidenceRefs          = 20
	maxReasonChars           = 500
	maxResultChars           = 6000
	maxEventObjectiveChars   = 240
	maxRefChars              = 200
	maxExpectedOutputs       = 8
	maxExpectedOutputChars   = 60
	delegateParticipantLabel = "delegate"
)

// Denial is a typed refusal of a delegation request.
type Denial struct {
	Code    string
	Message string
}

func (d *Denial) Error() string { return d.Code + ": " + d.Message }

func deny(code, format string, args ...any) *Denial {
	return &Denial{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Args are the delegate_task arguments after parsing.
type Args struct {
	Target         string
	Objective      string
	EvidenceRefs   []string
	ExpectedOutput []string
	Reason         string
	// Ignored lists model-supplied argument names that are not part of the contract (they never reach policy).
	Ignored []string
}

// Target is the resolved delegate channel.
type Target struct {
	ChannelID     string
	ChannelName   string
	Provider      string
	Model         string
	ParticipantID string // set when the target was named by an existing participant id
}

// Budget bounds one delegation.
type Budget struct {
	Tokens         int     `json:"max_tokens"`
	USD            float64 `json:"max_cost_usd"`
	TimeoutSeconds int     `json:"timeout_seconds"`
	MaxIterations  int     `json:"max_iterations"`
}

// EvidenceItem is one referenced piece of evidence, bounded, as shown to the delegate.
type EvidenceItem struct {
	Ref       string `json:"ref"`
	Kind      string `json:"kind"` // tool_execution | evidence | artifact
	Title     string `json:"title"`
	Content   string `json:"content,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Projection is what the delegate sees instead of the conversation: the objective, the referenced evidence and the
// expected shape of the answer. The handover brief is added by the runner.
type Projection struct {
	Objective      string
	Reason         string
	ExpectedOutput []string
	Evidence       []EvidenceItem
}

// ChannelResolver resolves and validates the delegate channel server-side (existence, user permission, key
// availability, cached readiness). It never contacts a provider.
type ChannelResolver interface {
	Resolve(ctx context.Context, p authctx.Principal, conversationID, target string) (*Target, *Denial)
}

// ApprovalRequest asks a human to approve a delegation (reusing the HITL interrupt mechanism).
type ApprovalRequest struct {
	Delegation     *database.Delegation
	Target         Target
	Requester      *database.Participant
	SameProvider   bool
	TimeoutSeconds int
	Evidence       []EvidenceItem
	// OnPending is called once the approval exists, with its id, before blocking for a decision.
	OnPending func(approvalID string)
}

// ApprovalResult is the human decision. TimedOut and Cancelled are mutually exclusive with an explicit decision.
type ApprovalResult struct {
	Approved   bool
	TimedOut   bool
	Cancelled  bool
	ApprovalID string
	DecidedBy  string
	Comment    string
}

// RunRequest is one bounded delegate run.
type RunRequest struct {
	Delegation    *database.Delegation
	Target        Target
	Requester     *database.Participant
	Projection    Projection
	Brief         string         // deterministic handover brief (already part of Package)
	Package       ContextPackage // exactly what is sent
	MessageID     string         // the delegate's contribution message (model calls are attributed to it)
	ParticipantID string         // the delegate participant
	Budget        Budget
	Principal     authctx.Principal
}

// RunOutput is the outcome of a delegate run. Refusal and Err are mutually exclusive.
type RunOutput struct {
	Text            string
	Refusal         *Refusal
	BudgetExhausted bool
	Err             error
}

// Refusal is a typed provider refusal of the delegate.
type Refusal struct {
	Category    string
	Explanation string
}

// Runner executes the delegate (implemented by the handler on top of the existing single-agent runner).
type Runner interface {
	RunDelegate(ctx context.Context, req RunRequest) RunOutput
}

// Approver asks a human (implemented by the handler on top of internal/hitl-style interrupts).
type Approver interface {
	ApproveDelegation(ctx context.Context, req ApprovalRequest) ApprovalResult
}

// Turn is the per-run context the handler attaches so the tool can emit stream events, count per-turn limits and
// recognise a delegate run (a delegate can never delegate).
type Turn struct {
	// Key identifies the user turn (per-turn limit). Empty falls back to the requesting message id.
	Key string
	// MessageID is the assistant message the delegator is writing.
	MessageID string
	// Emit publishes a stream event (SSE) and records it with the turn; may be nil.
	Emit func(eventType, message string, data interface{})
	// IsDelegate marks a delegate run.
	IsDelegate bool
}

type turnKey struct{}

// WithTurn attaches t to ctx.
func WithTurn(ctx context.Context, t Turn) context.Context {
	return context.WithValue(ctx, turnKey{}, &t)
}

// TurnFromContext returns the turn attached by WithTurn.
func TurnFromContext(ctx context.Context) (*Turn, bool) {
	if ctx == nil {
		return nil, false
	}
	t, ok := ctx.Value(turnKey{}).(*Turn)
	return t, ok && t != nil
}

// IsDelegateRun reports whether ctx belongs to a delegate run.
func IsDelegateRun(ctx context.Context) bool {
	t, ok := TurnFromContext(ctx)
	return ok && t.IsDelegate
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

func sameProvider(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)) && strings.TrimSpace(a) != ""
}
