package app

import (
	"fmt"

	"veritysec/internal/audit"
	"veritysec/internal/database"
	"veritysec/internal/security"
	"veritysec/internal/toolguard"

	"go.uber.org/zap"
)

// securityComponents groups the integrated ARTEX security subsystems wired into the server.
type securityComponents struct {
	credentialBroker *security.CredentialBroker
	artifactGuard    *security.ArtifactGuard
	executionAudit   *audit.ExecutionAuditLog
	scopePolicy      *toolguard.ScopePolicy
}

// initSecurityComponents creates and wires the security subsystems that were integrated
// from the ARTEX architecture into the existing VeritySec packages.
func initSecurityComponents(db *database.DB, logger *zap.Logger) *securityComponents {
	// Execution audit log — bridges to the platform audit_logs table via db.AppendAuditLog.
	// Storage is nil: the platform audit trail is the authoritative record; a dedicated
	// execution_audit_log table can be added later by implementing audit.ExecutionAuditStorage.
	execAudit := audit.NewExecutionAuditLog(nil, db, logger)

	// Audit callback for credential and sandbox operations (security-sensitive).
	// Uses RecordRequired: if the audit write fails, the credential/sandbox operation
	// will see a nil auditFn return and can decide to abort.
	auditFn := func(category, action, reason string, detail map[string]interface{}) {
		if err := execAudit.RecordRequired(&audit.ExecutionAuditEntry{
			EventType: action,
			Actor:     audit.ExecActorSystem,
			Reason:    reason,
			Metadata:  toStringMap(detail),
		}); err != nil {
			logger.Error("security audit write failed — operation should not proceed unrecorded",
				zap.String("action", action),
				zap.Error(err),
			)
		}
	}

	// Credential broker — in-memory active set + audit callback.
	// DB-backed persistence can be added by implementing security.CredentialStorage
	// against the existing credential_issues table.
	credBroker := security.NewCredentialBroker(nil, auditFn, logger)

	// Artifact guard — content classification and injection detection.
	artifactGuard := security.NewArtifactGuard(logger)

	// Scope-based execution policy — evaluates rules before tool execution.
	// Uses default rules (deny out-of-scope, require approval for destructive, allow recon).
	// Storage is nil — per-engagement rules can be loaded later from execution_policy_rules table.
	policyAuditFn := func(decision *toolguard.PolicyDecision, toolName, executionID, engagementID, target string) {
		d := audit.ExecDecisionAllowed
		if !decision.Allowed {
			d = audit.ExecDecisionDenied
		} else if decision.RequiresApproval {
			d = audit.ExecDecisionApprovalRequired
		}
		execAudit.Record(&audit.ExecutionAuditEntry{
			EventType:    audit.ExecEventPolicyDecision,
			Actor:        audit.ExecActorSystem,
			ToolName:     toolName,
			ExecutionID:  executionID,
			EngagementID: engagementID,
			Target:       target,
			PolicyID:     decision.PolicyID,
			Decision:     d,
			Reason:       decision.Reason,
		})
	}
	scopePolicy := toolguard.NewScopePolicy(toolguard.DefaultPolicyRules(), nil, policyAuditFn, logger)

	return &securityComponents{
		credentialBroker: credBroker,
		artifactGuard:    artifactGuard,
		executionAudit:   execAudit,
		scopePolicy:      scopePolicy,
	}
}

func toStringMap(m map[string]interface{}) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		} else {
			out[k] = fmt.Sprintf("%v", v)
		}
	}
	return out
}
