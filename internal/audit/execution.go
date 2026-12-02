package audit

import (
	"encoding/json"
	"time"

	"veritysec/internal/database"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

const (
	ExecEventPolicyDecision  = "policy_decision"
	ExecEventToolExecution   = "tool_execution"
	ExecEventCredentialIssue = "credential_issue"
	ExecEventCredentialRevoke = "credential_revoke"
	ExecEventArtifactIngest  = "artifact_ingest"
	ExecEventScopeCheck      = "scope_check"

	ExecActorModel  = "model"
	ExecActorHuman  = "human"
	ExecActorSystem = "system"

	ExecDecisionAllowed          = "allowed"
	ExecDecisionDenied           = "denied"
	ExecDecisionApprovalRequired = "approval_required"
	ExecDecisionApproved         = "approved"
	ExecDecisionRejected         = "rejected"
)

// ExecutionAuditEntry is one row in the execution audit log.
type ExecutionAuditEntry struct {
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

// ExecutionAuditStorage persists execution audit entries.
type ExecutionAuditStorage interface {
	InsertAuditEntry(e *ExecutionAuditEntry) error
	ListAuditEntries(engagementID string, limit int) ([]*ExecutionAuditEntry, error)
	ListAuditEntriesByExecution(executionID string) ([]*ExecutionAuditEntry, error)
}

// ExecutionAuditLog records security-relevant execution events.
// It bridges to the existing database.AppendAuditLog for unified audit storage.
type ExecutionAuditLog struct {
	storage ExecutionAuditStorage
	db      *database.DB
	logger  *zap.Logger
}

// NewExecutionAuditLog creates an execution audit log. If db is non-nil, entries
// are also bridged to the platform audit_logs table.
func NewExecutionAuditLog(storage ExecutionAuditStorage, db *database.DB, logger *zap.Logger) *ExecutionAuditLog {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &ExecutionAuditLog{storage: storage, db: db, logger: logger}
}

// Record persists an execution audit entry (best-effort: logs failures but does not block).
func (a *ExecutionAuditLog) Record(e *ExecutionAuditEntry) {
	_ = a.record(e)
}

// RecordRequired persists an execution audit entry and returns an error if the
// write fails. Security-sensitive actions should call this and abort when it
// returns non-nil — an unrecorded security event must not proceed.
func (a *ExecutionAuditLog) RecordRequired(e *ExecutionAuditEntry) error {
	return a.record(e)
}

func (a *ExecutionAuditLog) record(e *ExecutionAuditEntry) error {
	if a == nil {
		return nil
	}
	e.ID = uuid.NewString()
	e.Timestamp = time.Now().UTC()

	if a.storage != nil {
		if err := a.storage.InsertAuditEntry(e); err != nil {
			a.logger.Warn("failed to record execution audit entry",
				zap.String("event_type", e.EventType),
				zap.Error(err),
			)
			return err
		}
	}

	if a.db != nil {
		if err := a.bridgeToPlatformAudit(e); err != nil {
			return err
		}
	}
	return nil
}

// bridgeToPlatformAudit converts an ExecutionAuditEntry into a database.AuditLog
// entry for the unified platform audit trail.
func (a *ExecutionAuditLog) bridgeToPlatformAudit(e *ExecutionAuditEntry) error {
	detail := make(map[string]interface{})
	if e.ToolName != "" {
		detail["tool_name"] = e.ToolName
	}
	if e.ExecutionID != "" {
		detail["execution_id"] = e.ExecutionID
	}
	if e.PolicyID != "" {
		detail["policy_id"] = e.PolicyID
	}
	if e.Target != "" {
		detail["target"] = e.Target
	}
	if len(e.Constraints) > 0 {
		constraintsJSON, _ := json.Marshal(e.Constraints)
		detail["constraints"] = string(constraintsJSON)
	}
	for k, v := range e.Metadata {
		detail["meta_"+k] = v
	}

	result := "success"
	if e.Decision == ExecDecisionDenied || e.Decision == ExecDecisionRejected {
		result = "failure"
	}

	return a.db.AppendAuditLog(&database.AuditLog{
		ID:           e.ID,
		CreatedAt:    e.Timestamp,
		Level:        "info",
		Category:     "execution_security",
		Action:       e.EventType,
		Result:       result,
		Actor:        e.Actor,
		ResourceType: "tool_execution",
		ResourceID:   e.ExecutionID,
		Message:      e.Reason,
		Detail:       detail,
	})
}

// ListByEngagement returns execution audit entries for an engagement.
func (a *ExecutionAuditLog) ListByEngagement(engagementID string, limit int) ([]*ExecutionAuditEntry, error) {
	if a == nil || a.storage == nil {
		return nil, nil
	}
	return a.storage.ListAuditEntries(engagementID, limit)
}

// ListByExecution returns execution audit entries for a specific tool execution.
func (a *ExecutionAuditLog) ListByExecution(executionID string) ([]*ExecutionAuditEntry, error) {
	if a == nil || a.storage == nil {
		return nil, nil
	}
	return a.storage.ListAuditEntriesByExecution(executionID)
}
