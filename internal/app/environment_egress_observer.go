package app

import (
	"context"
	"encoding/json"
	"strings"

	"veritysec/internal/authctx"
	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/security"

	"go.uber.org/zap"
)

// environmentEgressObserver runs before dispatch for a resolved egress profile.
// It pins the exact profile revision to the execution, audits that the profile
// reached the execution boundary, then verifies the observed outbound path from
// that same boundary. Only pinning is synchronous; verification does not delay
// the tool.
func environmentEgressObserver(db *database.DB, logger *zap.Logger) security.EgressObserver {
	return func(ctx context.Context, toolName string, boundary security.EgressBoundary, egress *mcp.ResolvedEnvironment) error {
		if db == nil || egress == nil || strings.TrimSpace(egress.ID) == "" {
			return nil
		}
		executionID := strings.TrimSpace(mcp.MCPExecutionIDFromContext(ctx))
		if executionID == "" {
			return nil
		}
		snapshot := security.EgressProbeSnapshot{
			ProfileName:     egress.EgressProfile,
			ProfileVersion:  egress.EgressVersion,
			ProxyURL:        egress.EgressProxy,
			DNSResolver:     egress.EgressDNS,
			BindAddress:     egress.EgressBind,
			ProxychainsConf: egress.EgressProxychains,
			ExpectedIPs:     egress.EgressExpectedIPs,
			Runtime:         boundary.Runtime,
			Image:           boundary.Image,
			Network:         boundary.Network,
		}
		encoded, err := json.Marshal(snapshot)
		if err != nil {
			return err
		}
		actor := ""
		if principal, ok := authctx.PrincipalFromContext(ctx); ok {
			actor = principal.UserID
		}
		if err := db.PinExecutionEgress(database.ExecutionEgressPin{
			ExecutionID:    executionID,
			EnvironmentID:  egress.ID,
			ConversationID: mcp.MCPConversationIDFromContext(ctx),
			ToolName:       toolName,
			ProfileName:    egress.EgressProfile,
			ProfileVersion: egress.EgressVersion,
			Runtime:        boundary.Runtime,
			SnapshotJSON:   string(encoded),
		}); err != nil {
			return err
		}
		applied, _ := json.Marshal(map[string]interface{}{
			"execution_id": executionID,
			"profile":      egress.EgressProfile,
			"version":      egress.EgressVersion,
			"runtime":      boundary.Runtime,
			"network":      boundary.Network,
			"proxy":        egress.EgressProxy != "",
			"dns":          egress.EgressDNS != "",
			"bind":         egress.EgressBind != "",
			"proxychains":  egress.EgressProxychains != "",
		})
		_ = db.AppendEnvironmentAudit(egress.ID, actor, "egress.applied", toolName, string(applied))
		go verifyExecutionEgress(context.WithoutCancel(ctx), db, logger, executionID, egress.ID, toolName, actor, snapshot)
		return nil
	}
}

// verifyExecutionEgress asks the pinned execution boundary for its observed
// public IP and stores the observation with a distinct audit event. It never
// claims routing from the configuration alone.
func verifyExecutionEgress(ctx context.Context, db *database.DB, logger *zap.Logger, executionID, environmentID, toolName, actor string, snapshot security.EgressProbeSnapshot) {
	result := security.ProbeEgress(ctx, snapshot)
	status := database.EgressVerificationFailed
	event := "egress.verification_failed"
	if result.Verified {
		switch {
		case len(snapshot.ExpectedIPs) == 0:
			status, event = database.EgressVerificationObserved, "egress.observed"
		case database.EgressIPMatches(snapshot.ExpectedIPs, result.ObservedIP):
			status, event = database.EgressVerificationMatched, "egress.matched"
		default:
			status, event = database.EgressVerificationMismatched, "egress.mismatched"
		}
	}
	if err := db.RecordEgressVerification(&database.EgressVerification{
		ExecutionID:    executionID,
		EnvironmentID:  environmentID,
		ProfileName:    snapshot.ProfileName,
		ProfileVersion: snapshot.ProfileVersion,
		Status:         status,
		Method:         result.Method,
		ObservedIP:     result.ObservedIP,
		Detail:         result.Detail,
		Actor:          actor,
	}); err != nil {
		if logger != nil {
			logger.Warn("egress verification was not recorded", zap.Error(err), zap.String("executionId", executionID))
		}
		return
	}
	detail, _ := json.Marshal(map[string]interface{}{
		"execution_id": executionID,
		"profile":      snapshot.ProfileName,
		"version":      snapshot.ProfileVersion,
		"runtime":      snapshot.Runtime,
		"method":       result.Method,
		"observed_ip":  result.ObservedIP,
		"expected_ips": snapshot.ExpectedIPs,
		"status":       status,
	})
	_ = db.AppendEnvironmentAudit(environmentID, actor, event, toolName, string(detail))
}
