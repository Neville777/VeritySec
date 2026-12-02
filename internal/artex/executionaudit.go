// Package artex implements the ARTEX security boundary architecture:
// execution policy, credential brokering, and audit logging for
// isolated tool execution within engagement scope.
package artex

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

const (
	EventPolicyDecision  = "policy_decision"
	EventToolExecution   = "tool_execution"
	EventCredentialIssue = "credential_issue"
	EventCredentialRevoke = "credential_revoke"
	EventArtifactIngest  = "artifact_ingest"
	EventScopeCheck      = "scope_check"

	ActorModel  = "model"
	ActorHuman  = "human"
	ActorSystem = "system"

	DecisionAllowed          = "allowed"
	DecisionDenied           = "denied"
	DecisionApprovalRequired = "approval_required"
	DecisionApproved         = "approved"
	DecisionRejected         = "rejected"
)

// AuditEntry is one row in the execution audit log.
type AuditEntry struct {
	ID           string            `json:"id"`
	Timestamp    time.Time         `json:"timestamp"`
	EventType    string            `json:"event_type"`
	Actor        string            `json:"actor"`
	ToolName     string            `json:"tool_name,omitempty"`
	ExecutionID  string            `json:"execution_id,omitempty"`
	EngagementID string            `json:"engagement_id,omitempty"`
	PolicyID     string            `json:"policy_id,omitempty"`
	Decision     string            `json:"decision,omitempty"`
	Reason       string            `json:"reason,omitempty"`
	Constraints  []string          `json:"constraints,omitempty"`
	Target       string            `json:"target,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

// AuditStorage persists audit entries.
type AuditStorage interface {
	InsertAuditEntry(e *AuditEntry) error
	ListAuditEntries(engagementID string, limit int) ([]*AuditEntry, error)
	ListAuditEntriesByExecution(executionID string) ([]*AuditEntry, error)
}

// AuditLog records security-relevant events.
type AuditLog struct {
	storage AuditStorage
	logger  *zap.Logger
}

// NewAuditLog creates an audit log backed by the given storage.
func NewAuditLog(storage AuditStorage, logger *zap.Logger) *AuditLog {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &AuditLog{storage: storage, logger: logger}
}

// Record persists an audit entry. Fields ID and Timestamp are set automatically.
func (a *AuditLog) Record(e *AuditEntry) {
	if a == nil || a.storage == nil {
		return
	}
	e.ID = uuid.NewString()
	e.Timestamp = time.Now().UTC()
	if err := a.storage.InsertAuditEntry(e); err != nil {
		a.logger.Warn("failed to record audit entry",
			zap.String("event_type", e.EventType),
			zap.Error(err),
		)
	}
}

// RecordPolicyDecision is a convenience for logging policy evaluations.
func (a *AuditLog) RecordPolicyDecision(pd *PolicyDecision, toolName, executionID, engagementID, target string) {
	decision := DecisionAllowed
	if !pd.Allowed && pd.RequiresApproval {
		decision = DecisionApprovalRequired
	} else if !pd.Allowed {
		decision = DecisionDenied
	}
	a.Record(&AuditEntry{
		EventType:    EventPolicyDecision,
		Actor:        ActorSystem,
		ToolName:     toolName,
		ExecutionID:  executionID,
		EngagementID: engagementID,
		PolicyID:     pd.PolicyID,
		Decision:     decision,
		Reason:       pd.Reason,
		Constraints:  pd.Constraints,
		Target:       target,
	})
}

// RecordCredentialIssue logs a credential issuance.
func (a *AuditLog) RecordCredentialIssue(cred *IssuedCredential) {
	scopeJSON, _ := json.Marshal(cred.Scope)
	a.Record(&AuditEntry{
		EventType:    EventCredentialIssue,
		Actor:        ActorSystem,
		ToolName:     cred.ToolName,
		ExecutionID:  cred.ExecutionID,
		EngagementID: cred.EngagementID,
		Decision:     DecisionAllowed,
		Reason:       "credential issued",
		Metadata:     map[string]string{"credential_id": cred.ID, "scope": string(scopeJSON)},
	})
}

// RecordCredentialRevoke logs a credential revocation.
func (a *AuditLog) RecordCredentialRevoke(credID, engagementID, reason string) {
	a.Record(&AuditEntry{
		EventType:    EventCredentialRevoke,
		Actor:        ActorSystem,
		EngagementID: engagementID,
		Decision:     DecisionRejected,
		Reason:       reason,
		Metadata:     map[string]string{"credential_id": credID},
	})
}

// ListByEngagement returns audit entries for an engagement, newest first.
func (a *AuditLog) ListByEngagement(engagementID string, limit int) ([]*AuditEntry, error) {
	if a == nil || a.storage == nil {
		return nil, nil
	}
	return a.storage.ListAuditEntries(engagementID, limit)
}

// ListByExecution returns audit entries for a specific tool execution.
func (a *AuditLog) ListByExecution(executionID string) ([]*AuditEntry, error) {
	if a == nil || a.storage == nil {
		return nil, nil
	}
	return a.storage.ListAuditEntriesByExecution(executionID)
}
