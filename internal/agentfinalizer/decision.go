package agentfinalizer

import (
	"strings"

	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/multiagent"
)

const (
	StatusCompleted    = "completed"
	StatusInProgress   = "in_progress"
	StatusBlocked      = "blocked"
	StatusFailed       = "failed"
	StatusCancelled    = "cancelled"
	StatusAwaitingHITL = "awaiting_hitl"
	// StatusInfrastructureUnavailable means the run was stopped by the execution-runtime circuit breaker.
	StatusInfrastructureUnavailable = "infrastructure_unavailable"
	// StatusIterationLimitReached means the run hit its hard iteration ceiling and returned a partial report.
	StatusIterationLimitReached = "iteration_limit_reached"
	// StatusRefused: the provider refused the turn on policy grounds (typed refusal). It is never a verified answer.
	StatusRefused = "refused"

	ReasonVerified                  = "verified"
	ReasonPendingTools              = "pending_tool_executions"
	ReasonEmptyResponse             = "empty_response"
	ReasonAwaitingHITL              = "awaiting_hitl"
	ReasonFailed                    = "failed"
	ReasonCancelled                 = "cancelled"
	ReasonMissingEvidence           = "missing_execution_evidence"
	ReasonAnnouncedWork             = "announced_work_not_done"
	ReasonInfrastructureUnavailable = "infrastructure_unavailable"
	ReasonIterationLimitReached     = "iteration_limit_reached"
	// ReasonProviderPolicyRefusal: the provider ended the turn with a policy refusal.
	ReasonProviderPolicyRefusal = "provider_policy_refusal"
)

// Completion statuses exposed to clients (messages[].completionStatus and the SSE response payload).
const (
	CompletionCompleted  = "completed"
	CompletionRefused    = "refused"
	CompletionFailed     = "failed"
	CompletionIncomplete = "incomplete"
	CompletionCancelled  = "cancelled"
)

// Refusal is the provider's reason for refusing a turn.
type Refusal struct {
	Reason      string  `json:"reason"`
	Category    *string `json:"category"`
	Explanation *string `json:"explanation"`
}

// NewRefusal builds a provider_policy_refusal; empty strings become null.
func NewRefusal(category, explanation string) *Refusal {
	r := &Refusal{Reason: ReasonProviderPolicyRefusal}
	if c := strings.TrimSpace(category); c != "" {
		r.Category = &c
	}
	if e := strings.TrimSpace(explanation); e != "" {
		r.Explanation = &e
	}
	return r
}

// Decision is the single contract that may promote an agent run to a final
// user-facing answer. Natural-language assistant text is only a candidate until
// this object says Finalizable.
type Decision struct {
	Status               string   `json:"status"`
	Finalizable          bool     `json:"finalizable"`
	Finalized            bool     `json:"finalized"`
	CompletionReason     string   `json:"completionReason"`
	FinalText            string   `json:"finalText,omitempty"`
	EvidenceVerified     bool     `json:"evidenceVerified"`
	EvidenceRefs         []string `json:"evidenceRefs,omitempty"`
	PendingExecutionIDs  []string `json:"pendingExecutionIds,omitempty"`
	PendingToolRuns      []string `json:"pendingToolRuns,omitempty"`
	MissingChecks        []string `json:"missingChecks,omitempty"`
	AgentMode            string   `json:"agentMode,omitempty"`
	ConversationID       string   `json:"conversationId,omitempty"`
	AssistantMessageID   string   `json:"messageId,omitempty"`
	CandidateResponseLen int      `json:"candidateResponseLen,omitempty"`
	Refusal              *Refusal `json:"refusal,omitempty"`
}

// CompletionStatus maps the decision onto the client-facing completion status.
func (d Decision) CompletionStatus() string {
	switch d.Status {
	case StatusCompleted:
		if d.Finalizable {
			return CompletionCompleted
		}
		return CompletionIncomplete
	case StatusRefused:
		return CompletionRefused
	case StatusFailed:
		return CompletionFailed
	case StatusInfrastructureUnavailable:
		return CompletionFailed
	case StatusIterationLimitReached:
		return CompletionIncomplete
	case StatusCancelled:
		return CompletionCancelled
	}
	return CompletionIncomplete
}

type Input struct {
	Response                 string
	MCPExecutionIDs          []string
	ConversationID           string
	AssistantMessageID       string
	AgentMode                string
	Status                   string
	CompletionReason         string
	AwaitingHITL             bool
	RequireExecutionEvidence bool
	// Refusal is set when the run ended with a typed provider policy refusal. The decision is then terminal and
	// never finalized: no verified claim, no evidence verification.
	Refusal *Refusal
}

func FromRunResult(db *database.DB, result *multiagent.RunResult, in Input) Decision {
	if result != nil {
		if strings.TrimSpace(in.Response) == "" {
			in.Response = result.Response
		}
		if len(in.MCPExecutionIDs) == 0 {
			in.MCPExecutionIDs = result.MCPExecutionIDs
		}
		// Carry only terminal runtime outcomes through finalization. Finalization writes
		// completed/in_progress back into result.Status, so those values must not be
		// mistaken for run outcomes on a subsequent finalization pass.
		if result.Status == multiagent.RunStatusInfrastructureUnavailable {
			if strings.TrimSpace(in.Status) == "" {
				in.Status = StatusInfrastructureUnavailable
			}
			if strings.TrimSpace(in.CompletionReason) == "" {
				in.CompletionReason = ReasonInfrastructureUnavailable
			}
		}
		if result.Status == multiagent.RunStatusIterationLimitReached {
			if strings.TrimSpace(in.Status) == "" {
				in.Status = StatusIterationLimitReached
			}
			if strings.TrimSpace(in.CompletionReason) == "" {
				in.CompletionReason = ReasonIterationLimitReached
			}
		}
	}
	d := Decide(db, in)
	if result != nil {
		result.Finalized = d.Finalized
		result.Status = d.Status
		result.CompletionReason = d.CompletionReason
		result.EvidenceVerified = d.EvidenceVerified
		result.EvidenceRefs = append([]string(nil), d.EvidenceRefs...)
		result.PendingExecutionIDs = append([]string(nil), d.PendingExecutionIDs...)
		result.MissingChecks = append([]string(nil), d.MissingChecks...)
	}
	return d
}

func Decide(db *database.DB, in Input) Decision {
	text := strings.TrimSpace(in.Response)
	status := strings.TrimSpace(in.Status)
	if status == "" {
		status = StatusCompleted
	}
	reason := strings.TrimSpace(in.CompletionReason)
	if reason == "" {
		reason = ReasonVerified
	}
	d := Decision{
		Status:               status,
		CompletionReason:     reason,
		FinalText:            text,
		EvidenceVerified:     true,
		EvidenceRefs:         evidenceRefs(in.MCPExecutionIDs),
		AgentMode:            strings.TrimSpace(in.AgentMode),
		ConversationID:       strings.TrimSpace(in.ConversationID),
		AssistantMessageID:   strings.TrimSpace(in.AssistantMessageID),
		CandidateResponseLen: len([]rune(text)),
	}

	if in.Refusal != nil {
		d.Status = StatusRefused
		d.CompletionReason = ReasonProviderPolicyRefusal
		d.Finalizable = false
		d.Finalized = false
		d.EvidenceVerified = false
		d.Refusal = in.Refusal
		d.MissingChecks = append(d.MissingChecks, "the provider refused this request on policy grounds; the user must choose another model to continue")
		return d
	}
	if in.AwaitingHITL {
		d.Status = StatusAwaitingHITL
		d.CompletionReason = ReasonAwaitingHITL
		d.EvidenceVerified = false
		d.MissingChecks = append(d.MissingChecks, "workflow is awaiting HITL approval")
		return d
	}
	if status == StatusInfrastructureUnavailable || reason == ReasonInfrastructureUnavailable {
		d.Status = StatusInfrastructureUnavailable
		d.CompletionReason = ReasonInfrastructureUnavailable
		d.Finalizable = false
		d.Finalized = false
		d.EvidenceVerified = false
		d.MissingChecks = append(d.MissingChecks, "tool infrastructure is unavailable; the run was stopped without retrying")
		return d
	}
	if isEmptyCandidate(text) {
		d.Status = StatusBlocked
		d.CompletionReason = ReasonEmptyResponse
		d.EvidenceVerified = false
		d.MissingChecks = append(d.MissingChecks, "assistant final text is empty or only an empty-response placeholder")
		return d
	}
	if status == StatusIterationLimitReached || reason == ReasonIterationLimitReached {
		d.Status = StatusIterationLimitReached
		d.CompletionReason = ReasonIterationLimitReached
		d.Finalizable = true
		d.Finalized = true
		d.EvidenceVerified = false
		d.MissingChecks = append(d.MissingChecks, "iteration limit reached; partial report returned")
		return d
	}
	switch status {
	case StatusInProgress, StatusBlocked, StatusFailed, StatusCancelled, StatusAwaitingHITL:
		d.Status = status
		d.EvidenceVerified = false
		if d.CompletionReason == ReasonVerified {
			d.CompletionReason = status
		}
		d.MissingChecks = append(d.MissingChecks, "agent run status is "+status)
		return d
	}

	pending := pendingExecutions(db, in.MCPExecutionIDs)
	if len(pending) > 0 {
		d.Status = StatusInProgress
		d.CompletionReason = ReasonPendingTools
		d.EvidenceVerified = false
		d.PendingExecutionIDs = pending
		d.PendingToolRuns = append([]string(nil), pending...)
		d.MissingChecks = append(d.MissingChecks, "tool execution still queued or running")
		return d
	}

	if in.RequireExecutionEvidence && !hasCompletedEvidence(db, in.MCPExecutionIDs) {
		d.Status = StatusBlocked
		d.CompletionReason = ReasonMissingEvidence
		d.EvidenceVerified = false
		d.MissingChecks = append(d.MissingChecks, "execution evidence is required but no completed tool execution was recorded")
		return d
	}

	if AnnouncesPendingWork(text) {
		d.Status = StatusInProgress
		d.CompletionReason = ReasonAnnouncedWork
		d.EvidenceVerified = false
		d.MissingChecks = append(d.MissingChecks, "reply announces further work without a result")
		return d
	}

	d.Finalizable = true
	d.Finalized = true
	d.Status = StatusCompleted
	if d.CompletionReason == "" {
		d.CompletionReason = ReasonVerified
	}
	return d
}

func ResponsePayload(d Decision, extra map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{
		"finalized":           d.Finalized,
		"finalizable":         d.Finalizable,
		"status":              d.Status,
		"completionReason":    d.CompletionReason,
		"evidenceVerified":    d.EvidenceVerified,
		"evidenceRefs":        d.EvidenceRefs,
		"pendingExecutionIds": d.PendingExecutionIDs,
		"pendingToolRuns":     d.PendingToolRuns,
		"missingChecks":       d.MissingChecks,
		"completionStatus":    d.CompletionStatus(),
	}
	if d.Refusal != nil {
		out["refusal"] = d.Refusal
	}
	if d.ConversationID != "" {
		out["conversationId"] = d.ConversationID
	}
	if d.AssistantMessageID != "" {
		out["messageId"] = d.AssistantMessageID
	}
	if d.AgentMode != "" {
		out["agentMode"] = d.AgentMode
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func isEmptyCandidate(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return true
	}
	return strings.Contains(s, "no assistant text was captured") ||
		strings.Contains(s, "no assistant text output was captured")
}

func evidenceRefs(ids []string) []string {
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, "mcp_execution:"+id)
	}
	return out
}

func pendingExecutions(db *database.DB, ids []string) []string {
	if db == nil || len(ids) == 0 {
		return nil
	}
	out := make([]string, 0)
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		exec, err := db.GetToolExecution(id)
		if err != nil || exec == nil {
			continue
		}
		switch strings.TrimSpace(exec.Status) {
		case mcp.ToolExecutionStatusQueued, mcp.ToolExecutionStatusRunning:
			out = append(out, id)
		}
	}
	return out
}

func hasCompletedEvidence(db *database.DB, ids []string) bool {
	if db == nil || len(ids) == 0 {
		return false
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		exec, err := db.GetToolExecution(id)
		if err != nil || exec == nil {
			continue
		}
		if strings.TrimSpace(exec.Status) == mcp.ToolExecutionStatusCompleted {
			return true
		}
	}
	return false
}

// pendingWorkIntentPhrases are lower-case phrases that, in the last paragraph of a reply,
// signal the model announced a next step instead of delivering a result.
var pendingWorkIntentPhrases = []string{
	"let me", "i'll", "i will", "next i", "now i'll", "now let me", "i'm going to",
	"let's", "first i'll", "then i'll", "i need to", "i still need",
}

// AnnouncesPendingWork reports whether the reply ends on an announced next step: its last
// non-empty paragraph contains an intent phrase, or the text ends with ':' or '...'.
func AnnouncesPendingWork(text string) bool {
	text = strings.TrimSpace(text)
	if text == "" {
		return false
	}
	if strings.HasSuffix(text, ":") || strings.HasSuffix(text, "...") || strings.HasSuffix(text, "\u2026") {
		return true
	}
	paras := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n\n")
	last := ""
	for i := len(paras) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(paras[i]); t != "" {
			last = t
			break
		}
	}
	last = strings.ToLower(strings.ReplaceAll(last, "\u2019", "'"))
	for _, phrase := range pendingWorkIntentPhrases {
		if strings.Contains(last, phrase) {
			return true
		}
	}
	return false
}
