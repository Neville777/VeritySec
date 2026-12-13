package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"veritysec/internal/agent"
	"veritysec/internal/authctx"
	"veritysec/internal/database"
	"veritysec/internal/delegation"
	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"
	"veritysec/internal/security"
)

func mcpToolAuthorizer(db *database.DB) func(context.Context, string, map[string]interface{}) error {
	return func(ctx context.Context, toolName string, args map[string]interface{}) error {
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok {
			return fmt.Errorf("missing authenticated principal")
		}
		if err := authorizeEnvironmentToolUse(ctx, db, toolName, args); err != nil {
			return err
		}
		require := func(permission string) error {
			if !principal.HasPermission(permission) {
				return fmt.Errorf("missing permission %s", permission)
			}
			return nil
		}
		resource := func(permission, resourceType, argument string) error {
			if err := require(permission); err != nil {
				return err
			}
			id := mcpAuthorizationString(args, argument)
			if id == "" {
				return fmt.Errorf("%s is required", argument)
			}
			if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), resourceType, id) {
				return fmt.Errorf("no access to %s %s", resourceType, id)
			}
			if err := authorizeMCPProjectResourceBoundary(ctx, db, resourceType, id); err != nil {
				return err
			}
			return nil
		}
		toolExecutionResource := func(permission string) error {
			if err := require(permission); err != nil {
				return err
			}
			id := mcpAuthorizationString(args, "execution_id")
			if id == "" || db == nil || !db.UserCanAccessToolExecution(principal.UserID, principal.ScopeFor(permission), id) {
				return fmt.Errorf("no access to tool execution %s", id)
			}
			return nil
		}

		switch toolName {
		case builtin.ToolWebshellExec, builtin.ToolWebshellFileWrite:
			return resource("webshell:write", "webshell", "connection_id")
		case builtin.ToolWebshellFileList, builtin.ToolWebshellFileRead:
			return resource("webshell:read", "webshell", "connection_id")
		case builtin.ToolManageWebshellList:
			return require("webshell:read")
		case builtin.ToolManageWebshellAdd:
			return require("webshell:write")
		case builtin.ToolManageWebshellUpdate, builtin.ToolManageWebshellTest:
			return resource("webshell:write", "webshell", "connection_id")
		case builtin.ToolManageWebshellDelete:
			return resource("webshell:delete", "webshell", "connection_id")
		case builtin.ToolRecordVulnerability:
			if err := require("vulnerability:write"); err != nil {
				return err
			}
			conversationID := mcpAuthorizationString(args, "conversation_id")
			if conversationID == "" {
				conversationID = mcpAuthorizationConversationID(ctx)
			}
			if conversationID == "" || db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("vulnerability:write"), "conversation", conversationID) {
				return fmt.Errorf("no access to conversation %s", conversationID)
			}
			return nil
		case builtin.ToolListVulnerabilities:
			if err := require("vulnerability:read"); err != nil {
				return err
			}
			conversationID := mcpAuthorizationConversationID(ctx)
			if conversationID == "" || db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("vulnerability:read"), "conversation", conversationID) {
				return fmt.Errorf("no access to conversation %s", conversationID)
			}
			return nil
		case builtin.ToolGetVulnerability, builtin.ToolUpdateVulnerabilityStatus:
			permission := "vulnerability:read"
			if toolName == builtin.ToolUpdateVulnerabilityStatus {
				permission = "vulnerability:write"
			}
			if err := require(permission); err != nil {
				return err
			}
			id := mcpAuthorizationString(args, "id")
			if db == nil || id == "" || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "vulnerability", id) {
				return fmt.Errorf("no access to vulnerability %s", id)
			}
			convID := mcpAuthorizationConversationID(ctx)
			if r, err := db.GetVulnerabilityRetest(convID); err != nil {
				return err
			} else if r != nil {
				if r.VulnerabilityID != id || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "conversation", convID) {
					return fmt.Errorf("no access to retest vulnerability %s", id)
				}
				filter := mcpEffectiveProjectFilter(ctx, db)
				if (filter == database.ProjectFilterUnbound && r.SourceProjectID != "") || (filter != "" && filter != database.ProjectFilterUnbound && filter != r.SourceProjectID) {
					return fmt.Errorf("retest conversation conflicts with current project scope")
				}
				v, err := db.GetVulnerability(id)
				if err != nil {
					return err
				}
				projectID, err := db.GetConversationProjectID(convID)
				if err != nil || !canAccessVulnerabilityForRetest(db, v, convID, projectID) {
					return fmt.Errorf("retest conversation project no longer matches vulnerability %s", id)
				}
				return nil
			}
			return authorizeMCPProjectResourceBoundary(ctx, db, "vulnerability", id)
		case builtin.ToolQueryAssets:
			return require("asset:read")
		case builtin.ToolGetAsset:
			return resource("asset:read", "asset", "id")
		case builtin.ToolCreateAsset:
			if err := require("asset:write"); err != nil {
				return err
			}
			if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" && (db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("asset:write"), "project", projectID)) {
				return fmt.Errorf("no access to project %s", projectID)
			}
			return nil
		case builtin.ToolUpdateAsset, builtin.ToolCompleteAssetScan:
			if err := resource("asset:write", "asset", "id"); err != nil {
				return err
			}
			if toolName == builtin.ToolCompleteAssetScan {
				conversationID := mcpAuthorizationConversationID(ctx)
				if conversationID == "" || db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("asset:write"), "conversation", conversationID) {
					return fmt.Errorf("no access to conversation %s", conversationID)
				}
				return nil
			}
			if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" && (db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("asset:write"), "project", projectID)) {
				return fmt.Errorf("no access to project %s", projectID)
			}
			return nil
		case builtin.ToolDeleteAsset:
			return resource("asset:delete", "asset", "id")
		case builtin.ToolUpsertProjectFact, builtin.ToolDeprecateProjectFact, builtin.ToolRestoreProjectFact:
			return authorizeProjectTool(ctx, principal, db, "project:write")
		case builtin.ToolGetProjectFact, builtin.ToolListProjectFacts, builtin.ToolSearchProjectFacts:
			return authorizeProjectTool(ctx, principal, db, "project:read")
		case builtin.ToolListKnowledgeRiskTypes, builtin.ToolSearchKnowledgeBase:
			return require("knowledge:read")
		case builtin.ToolSearchBreachIntel:
			return require("knowledge:read")
		case builtin.ToolIngestBreachReport:
			return require("knowledge:write")
		case builtin.ToolEnvironmentActivity, builtin.ToolEnvironmentPolicy, builtin.ToolEnvironmentCapabilities,
			builtin.ToolEnvironmentContext, builtin.ToolEnvironmentEgress, builtin.ToolInvestigationStatus, ReadEvidenceToolName, QueryExecutionResultToolName:
			if err := require("project:read"); err != nil {
				return err
			}
			return conversationScopedAccess(ctx, principal, db, "project:read")
		case builtin.ToolEnvironmentObjective:
			permission := "project:read"
			switch mcpAuthorizationString(args, "action") {
			case "create", "update":
				permission = "project:write"
			}
			if err := require(permission); err != nil {
				return err
			}
			return conversationScopedAccess(ctx, principal, db, permission)
		case builtin.ToolCampaignCreate:
			if err := require("project:write"); err != nil {
				return err
			}
			return conversationScopedAccess(ctx, principal, db, "project:write")
		case builtin.ToolEnvironmentWork, builtin.ToolEnvironmentInvestigations:
			permission := "project:read"
			switch mcpAuthorizationString(args, "action") {
			case "", "list", "status":
			default:
				permission = "project:write"
			}
			if err := require(permission); err != nil {
				return err
			}
			return conversationScopedAccess(ctx, principal, db, permission)
		case builtin.ToolInvestigationCheck:
			if err := require("project:write"); err != nil {
				return err
			}
			return conversationScopedAccess(ctx, principal, db, "project:write")
		case builtin.ToolListHypotheses:
			return require("project:read")
		case builtin.ToolCreateHypothesis, builtin.ToolLinkHypothesisEvidence,
			builtin.ToolAddApplicabilityCheck, builtin.ToolSetHypothesisStatus, builtin.ToolPromoteHypothesis:
			return require("project:write")
		case builtin.ToolQueryKnowledgeGraph:
			return require("project:read")
		case builtin.ToolAddKnowledgeNode, builtin.ToolAddKnowledgeEdge:
			return require("project:write")
		case builtin.ToolSearchMethodology, builtin.ToolRateMethodology:
			return require("knowledge:read")
		case builtin.ToolRecordMethodology, builtin.ToolDeprecateMethodology:
			return require("knowledge:write")
		case builtin.ToolAnalyzeImage:
			return require("agent:execute")
		case builtin.ToolGetToolExecution, builtin.ToolWaitToolExecution:
			return toolExecutionResource("monitor:read")
		case builtin.ToolCancelToolExecution:
			return toolExecutionResource("monitor:write")
		case builtin.ToolBatchTaskList:
			return require("tasks:read")
		case builtin.ToolBatchTaskGet:
			return resource("tasks:read", "batch_task", "queue_id")
		case builtin.ToolBatchTaskCreate:
			if err := require("tasks:write"); err != nil {
				return err
			}
			if projectID := mcpAuthorizationString(args, "project_id"); projectID != "" && (db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor("tasks:write"), "project", projectID)) {
				return fmt.Errorf("no access to project %s", projectID)
			}
			return nil
		case builtin.ToolBatchTaskDelete, builtin.ToolBatchTaskRemove:
			return resource("tasks:delete", "batch_task", "queue_id")
		case builtin.ToolBatchTaskStart, builtin.ToolBatchTaskRerun, builtin.ToolBatchTaskPause,
			builtin.ToolBatchTaskUpdateMetadata, builtin.ToolBatchTaskUpdateSchedule,
			builtin.ToolBatchTaskScheduleEnabled, builtin.ToolBatchTaskAdd, builtin.ToolBatchTaskUpdate:
			return resource("tasks:write", "batch_task", "queue_id")
		case builtin.ToolC2Listener:
			return authorizeC2Action(ctx, principal, db, args, "c2_listener", "listener_id")
		case builtin.ToolC2Session, builtin.ToolC2Task, builtin.ToolC2File:
			if toolName == builtin.ToolC2File && mcpAuthorizationString(args, "action") == "get_result" {
				return authorizeC2Action(ctx, principal, db, args, "c2_task", "task_id")
			}
			return authorizeC2Action(ctx, principal, db, args, "c2_session", "session_id")
		case builtin.ToolC2TaskManage:
			return authorizeC2Action(ctx, principal, db, args, "c2_task", "task_id")
		case builtin.ToolC2Payload:
			return resource("c2:write", "c2_listener", "listener_id")
		case builtin.ToolC2Event:
			if id := mcpAuthorizationString(args, "session_id"); id != "" {
				return resource("c2:read", "c2_session", "session_id")
			}
			if id := mcpAuthorizationString(args, "task_id"); id != "" {
				return resource("c2:read", "c2_task", "task_id")
			}
			if filter := mcpEffectiveProjectFilter(ctx, db); filter != "" {
				return require("c2:read")
			}
			if principal.ScopeFor("c2:read") != database.RBACScopeAll {
				return fmt.Errorf("unfiltered C2 event list requires global scope")
			}
			return require("c2:read")
		case builtin.ToolC2Profile:
			// Profiles are process-global and do not yet have an owner. Writes are
			// therefore reserved for global scope; reads require c2:read.
			if mcpAuthorizationString(args, "action") == "list" || mcpAuthorizationString(args, "action") == "get" {
				return require("c2:read")
			}
			permission := "c2:write"
			if mcpAuthorizationString(args, "action") == "delete" {
				permission = "c2:delete"
			}
			if principal.ScopeFor(permission) != database.RBACScopeAll {
				return fmt.Errorf("C2 profile mutation requires global scope")
			}
			if mcpAuthorizationString(args, "action") == "delete" {
				return require("c2:delete")
			}
			return require("c2:write")
		case EngagementStageToolName:
			if err := fillStageEngagementID(ctx, db, args); err != nil {
				return err
			}
			if err := fillStageDefault(db, args); err != nil {
				return err
			}
			return resource("project:write", "engagement", "engagement_id")
		default:
			if builtin.IsBuiltinTool(toolName) {
				return fmt.Errorf("no authorization policy registered for builtin tool %s", toolName)
			}
			if principal.HasPermission("agent:local-execute") {
				return nil
			}
			return fmt.Errorf("missing agent:local-execute")
		}
	}
}

// authorizeEnvironmentToolUse applies the execution policy owned by the single
// environment a call resolves to. It fails closed when no environment context
// can be established, so no execution route bypasses environment governance.
func authorizeEnvironmentToolUse(ctx context.Context, db *database.DB, toolName string, args map[string]interface{}) error {
	if db == nil || strings.TrimSpace(toolName) == "" {
		return nil
	}
	principal, ok := authctx.PrincipalFromContext(ctx)
	if !ok {
		return fmt.Errorf("missing authenticated principal")
	}
	executionID := mcp.MCPExecutionIDFromContext(ctx)
	envID, conversationID, err := resolveExecutionEnvironment(ctx, db, principal)
	if err != nil {
		return err
	}
	if envID == "" {
		if database.EnvironmentMetadataTool(toolName) || !mcp.IsDirectMCPHTTP(ctx) {
			return nil
		}
		recordExecutionDecision(db, "", principal.UserID, "execution.denied", executionID, toolName, "no environment context")
		return fmt.Errorf("no environment context: a direct MCP execution needs X-Conversation-ID or X-Environment-ID")
	}
	if ref := mcp.ResolvedEnvironmentFromContext(ctx); ref != nil {
		ref.ID = envID
		if pin, perr := db.GetExecutionEgressPin(executionID); perr == nil && pin != nil && pin.EnvironmentID == envID && executionID != "" {
			// A resumed execution keeps the exact revision it started with,
			// even if the environment profile changed in the meantime.
			var snapshot security.EgressProbeSnapshot
			if json.Unmarshal([]byte(pin.SnapshotJSON), &snapshot) == nil && snapshot.ProfileName != "" {
				ref.EgressProfile = snapshot.ProfileName
				ref.EgressVersion = snapshot.ProfileVersion
				ref.EgressProxy = snapshot.ProxyURL
				ref.EgressDNS = snapshot.DNSResolver
				ref.EgressBind = snapshot.BindAddress
				ref.EgressProxychains = snapshot.ProxychainsConf
				ref.EgressExpectedIPs = snapshot.ExpectedIPs
				if !database.EnvironmentMetadataTool(toolName) {
					detail, _ := json.Marshal(map[string]interface{}{
						"execution_id": executionID, "profile": pin.ProfileName, "version": pin.ProfileVersion,
					})
					_ = db.AppendEnvironmentAudit(envID, principal.UserID, "egress.recovered", toolName, string(detail))
				}
				goto environmentPolicy
			}
		}
		egress, eerr := db.GetEnvironmentEgress(envID)
		if eerr != nil {
			recordExecutionDecision(db, envID, principal.UserID, "execution.denied", executionID, toolName, "egress profile unreadable")
			return fmt.Errorf("environment egress profile could not be read: %w", eerr)
		}
		if egress != nil {
			ref.EgressProfile = egress.Name
			ref.EgressVersion = egress.Version
			ref.EgressProxy = egress.ProxyURL
			ref.EgressDNS = egress.DNSResolver
			ref.EgressBind = egress.BindAddress
			ref.EgressProxychains = egress.ProxychainsConf
			ref.EgressExpectedIPs = egress.ExpectedIPs
			if !database.EnvironmentMetadataTool(toolName) {
				detail, _ := json.Marshal(map[string]interface{}{
					"execution_id": executionID, "profile": egress.Name, "version": egress.Version,
					"proxy": egress.ProxyURL != "", "dns": egress.DNSResolver != "", "bind": egress.BindAddress != "",
				})
				_ = db.AppendEnvironmentAudit(envID, principal.UserID, "egress.resolved", toolName, string(detail))
			}
		}
	}
environmentPolicy:
	allowed, reason := db.EnvironmentToolAllowed(envID, toolName)
	if !allowed {
		recordExecutionDecision(db, envID, principal.UserID, "execution.denied", executionID, toolName, reason)
		return fmt.Errorf("%s", reason)
	}
	policy, err := db.GetEnvironmentPolicy(envID)
	if err != nil {
		return fmt.Errorf("failed to read environment policy: %w", err)
	}
	slotHeld := false
	if policy.MaxConcurrentExecutions > 0 && executionID != "" {
		if err := db.ReserveEnvironmentConcurrency(envID, conversationID, executionID, policy.MaxConcurrentExecutions); err != nil {
			recordExecutionDecision(db, envID, principal.UserID, "execution.denied", executionID, toolName, err.Error())
			return fmt.Errorf("environment concurrency limit reached: %w; wait for one to finish and retry", err)
		}
		slotHeld = true
	}
	if strings.EqualFold(policy.ApprovalMode, database.EnvironmentApprovalRequired) && !database.EnvironmentMetadataTool(toolName) &&
		!delegationHoldSuppressed(ctx, toolName, args) {
		egressVersion := 0
		if ref := mcp.ResolvedEnvironmentFromContext(ctx); ref != nil {
			egressVersion = ref.EgressVersion
		}
		if err := authorizeEnvironmentApproval(ctx, db, envID, conversationID, principal, toolName, args, policy, egressVersion, executionID); err != nil {
			// A held approval never reaches dispatch, so no completion hook
			// will run. Give the concurrency slot back immediately.
			if slotHeld {
				db.ReleaseEnvironmentReservationsForExecution(executionID)
			}
			return err
		}
	}
	recordExecutionDecision(db, envID, principal.UserID, "execution.authorized", executionID, toolName, "")
	return nil
}

// resolveExecutionEnvironment returns exactly one authorized environment. A
// conversation and an explicit environment header must agree when both exist.
func resolveExecutionEnvironment(ctx context.Context, db *database.DB, principal authctx.Principal) (envID, conversationID string, err error) {
	conversationID = mcpAuthorizationConversationID(ctx)
	explicitEnv := strings.TrimSpace(mcp.MCPEnvironmentIDFromContext(ctx))
	if conversationID != "" {
		env, rerr := db.ResolveEnvironmentForConversation(conversationID)
		if rerr != nil || env == nil {
			return "", conversationID, fmt.Errorf("conversation %s has no environment", conversationID)
		}
		accessible := db.UserCanAccessResource(principal.UserID, principal.ScopeFor("project:read"), "conversation", conversationID)
		if !accessible {
			// Environment membership is an access path to the conversations
			// attached to that environment.
			accessible = db.EnvironmentRole(env.ID, principal.UserID) != "" || strings.TrimSpace(env.OwnerID) == principal.UserID
		}
		if !accessible {
			return "", conversationID, fmt.Errorf("no access to conversation %s", conversationID)
		}
		if explicitEnv != "" && explicitEnv != env.ID {
			return "", conversationID, fmt.Errorf("conversation %s belongs to environment %s, not %s", conversationID, env.ID, explicitEnv)
		}
		return env.ID, conversationID, nil
	}
	if explicitEnv != "" {
		if !db.EnvironmentAccessibleBy(explicitEnv, principal.UserID, principal.ScopeFor("project:read")) {
			return "", "", fmt.Errorf("no access to environment %s", explicitEnv)
		}
		return explicitEnv, "", nil
	}
	engagementID := ""
	if exec, ok := mcp.ExecutionContextFromContext(ctx); ok && strings.TrimSpace(exec.EngagementID) != "" {
		engagementID = strings.TrimSpace(exec.EngagementID)
	}
	if engagementID == "" {
		engagementID = strings.TrimSpace(mcp.EngagementIDFromContext(ctx))
	}
	if engagementID != "" {
		if !db.UserCanAccessEngagement(principal.UserID, principal.ScopeFor("project:read"), engagementID) {
			return "", "", fmt.Errorf("no access to engagement %s", engagementID)
		}
		return db.EngagementEnvironmentID(engagementID), "", nil
	}
	return "", "", nil
}

// delegationApprovalOwner decides who asks a human for a delegate_task call (set by the app once the delegation
// service exists). Without it nothing is suppressed.
var delegationApprovalOwner atomic.Value // func(context.Context, map[string]interface{}) delegation.Asker

// SetDelegationApprovalOwner installs the resolver used to keep the environment approval hold from adding a second
// prompt to a delegate_task call that the delegation service itself approves.
func SetDelegationApprovalOwner(fn func(context.Context, map[string]interface{}) delegation.Asker) {
	delegationApprovalOwner.Store(fn)
}

// delegationHoldSuppressed reports whether the environment approval hold must not hold this call: it is a
// delegate_task call whose single authoritative approval is the delegation's own (or the call is refused anyway).
// The environment still decides whether delegation is permitted at all (EnvironmentToolAllowed, checked before).
func delegationHoldSuppressed(ctx context.Context, toolName string, args map[string]interface{}) bool {
	if !strings.EqualFold(strings.TrimSpace(toolName), builtin.ToolDelegateTask) {
		return false
	}
	fn, _ := delegationApprovalOwner.Load().(func(context.Context, map[string]interface{}) delegation.Asker)
	if fn == nil {
		return false
	}
	return fn(ctx, args).SuppressesEnvironmentHold()
}

// authorizeEnvironmentApproval consumes an approval bound to this exact
// execution request or records a pending one and holds the call.
func authorizeEnvironmentApproval(ctx context.Context, db *database.DB, environmentID, conversationID string, principal authctx.Principal, toolName string, args map[string]interface{}, policy *database.EnvironmentPolicy, egressVersion int, executionID string) error {
	now := time.Now().UTC()
	hash := database.HashApprovalArguments(args)
	capabilityVersion := db.EnvironmentCapabilityVersion(environmentID, toolName)
	ok, approval, err := db.ConsumeEnvironmentApproval(environmentID, conversationID, principal.UserID, toolName, hash,
		policy.Version, capabilityVersion, egressVersion, executionID, now)
	if err != nil {
		recordExecutionDecision(db, environmentID, principal.UserID, "execution.denied", executionID, toolName, "approval lookup failed")
		return fmt.Errorf("failed to check environment approval: %w", err)
	}
	if ok {
		recordExecutionDecision(db, environmentID, principal.UserID, "approval.consumed", executionID, toolName, approval.ID)
		return nil
	}
	req, created, err := db.RequestEnvironmentApproval(environmentID, conversationID, principal.UserID, toolName, hash,
		policy.Version, capabilityVersion, egressVersion, now, 30*time.Minute)
	if err != nil {
		return fmt.Errorf("failed to request environment approval: %w", err)
	}
	if created {
		detail, _ := json.Marshal(map[string]interface{}{
			"tool": toolName, "egress_version": egressVersion, "capability_version": capabilityVersion, "policy_version": policy.Version,
		})
		_ = db.AppendEnvironmentAudit(environmentID, principal.UserID, "approval.requested", req.ID, string(detail))
	}
	recordExecutionDecision(db, environmentID, principal.UserID, "execution.denied", executionID, toolName, "approval required "+req.ID)
	if egressVersion > 0 {
		return fmt.Errorf("approval required: %s; this call is bound to egress revision %d, so changing the environment egress profile requires a new approval. Approve it in the environment governance view, then retry with identical arguments", req.ID, egressVersion)
	}
	return fmt.Errorf("approval required: %s; a person must approve this %s call in the environment governance view, then retry with identical arguments", req.ID, toolName)
}

func recordExecutionDecision(db *database.DB, environmentID, actor, event, executionID, toolName, detail string) {
	if db == nil || environmentID == "" {
		return
	}
	if detail == "" {
		detail = "{}"
	} else if strings.HasPrefix(detail, "{") {
		// already JSON
	} else {
		encoded, _ := json.Marshal(map[string]string{"reason": detail})
		detail = string(encoded)
	}
	subject := executionID
	if subject == "" {
		subject = toolName
	}
	_ = db.AppendEnvironmentAudit(environmentID, actor, event, subject, detail)
}

func externalMCPToolAuthorizer(db *database.DB) func(context.Context, string, map[string]interface{}) error {
	return func(ctx context.Context, toolName string, args map[string]interface{}) error {
		principal, ok := authctx.PrincipalFromContext(ctx)
		if !ok {
			return fmt.Errorf("missing authenticated principal")
		}
		if !principal.HasPermission("mcp:external:execute") {
			return fmt.Errorf("missing permission mcp:external:execute")
		}
		if principal.ScopeFor("mcp:external:execute") != database.RBACScopeAll {
			return fmt.Errorf("external MCP invocation requires global scope")
		}
		if strings.TrimSpace(toolName) == "" {
			return fmt.Errorf("missing external tool name")
		}
		if err := authorizeEnvironmentToolUse(ctx, db, toolName, args); err != nil {
			return err
		}
		return nil
	}
}

// conversationScopedAccess requires that the caller can reach the conversation
// that the tool is running in. Environment membership is one of the accepted
// paths, so this works for project-less conversations inside an environment.
func conversationScopedAccess(ctx context.Context, principal authctx.Principal, db *database.DB, permission string) error {
	conversationID := mcpAuthorizationConversationID(ctx)
	if conversationID == "" || db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "conversation", conversationID) {
		return fmt.Errorf("no access to conversation %s", conversationID)
	}
	return nil
}

func authorizeC2Action(ctx context.Context, principal authctx.Principal, db *database.DB, args map[string]interface{}, resourceType, argument string) error {
	action := mcpAuthorizationString(args, "action")
	permission := "c2:write"
	if action == "list" || action == "get" || action == "get_result" || action == "wait" {
		permission = "c2:read"
	} else if action == "delete" || action == "delete_batch" {
		permission = "c2:delete"
	}
	if !principal.HasPermission(permission) {
		return fmt.Errorf("missing permission %s", permission)
	}
	id := mcpAuthorizationString(args, argument)
	if action == "delete_batch" {
		ids := mcpAuthorizationStrings(args, argument+"s")
		if len(ids) == 0 {
			return fmt.Errorf("missing resource identifiers %ss", argument)
		}
		for _, candidate := range ids {
			if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), resourceType, candidate) {
				return fmt.Errorf("no access to %s %s", resourceType, candidate)
			}
			if err := authorizeMCPProjectResourceBoundary(ctx, db, resourceType, candidate); err != nil {
				return err
			}
		}
		return nil
	}
	if id == "" {
		if action == "create" {
			projectID := mcpAuthorizationString(args, "project_id")
			if projectID == "" {
				projectID = mcpEffectiveProjectFilter(ctx, db)
				if projectID == database.ProjectFilterUnbound {
					projectID = ""
				}
			}
			if projectID != "" && (db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "project", projectID)) {
				return fmt.Errorf("no access to project %s", projectID)
			}
			return nil
		}
		if action == "list" {
			return nil
		}
		return fmt.Errorf("missing resource identifier %s", argument)
	}
	if db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), resourceType, id) {
		return fmt.Errorf("no access to %s %s", resourceType, id)
	}
	if err := authorizeMCPProjectResourceBoundary(ctx, db, resourceType, id); err != nil {
		return err
	}
	return nil
}

func authorizeMCPProjectResourceBoundary(ctx context.Context, db *database.DB, resourceType, resourceID string) error {
	filter := mcpEffectiveProjectFilter(ctx, db)
	if filter == "" || db == nil {
		return nil
	}
	projectID, ok, err := mcpResourceProjectID(db, resourceType, resourceID)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	if filter == database.ProjectFilterUnbound {
		if projectID != "" {
			return fmt.Errorf("resource %s %s belongs to project %s, current conversation is unbound", resourceType, resourceID, projectID)
		}
		return nil
	}
	if projectID != filter {
		if projectID == "" {
			return fmt.Errorf("resource %s %s is unbound, current conversation project is %s", resourceType, resourceID, filter)
		}
		return fmt.Errorf("resource %s %s belongs to project %s, current conversation project is %s", resourceType, resourceID, projectID, filter)
	}
	return nil
}

func mcpResourceProjectID(db *database.DB, resourceType, resourceID string) (string, bool, error) {
	switch resourceType {
	case "webshell":
		conn, err := db.GetWebshellConnection(resourceID)
		if err != nil {
			return "", true, err
		}
		if conn == nil {
			return "", true, fmt.Errorf("webshell not found")
		}
		return strings.TrimSpace(conn.ProjectID), true, nil
	case "c2_listener":
		listener, err := db.GetC2Listener(resourceID)
		if err != nil {
			return "", true, err
		}
		if listener == nil {
			return "", true, fmt.Errorf("listener not found")
		}
		return strings.TrimSpace(listener.ProjectID), true, nil
	case "c2_session":
		session, err := db.GetC2Session(resourceID)
		if err != nil {
			return "", true, err
		}
		if session == nil {
			return "", true, fmt.Errorf("session not found")
		}
		return mcpResourceProjectID(db, "c2_listener", session.ListenerID)
	case "c2_task":
		task, err := db.GetC2Task(resourceID)
		if err != nil {
			return "", true, err
		}
		if task == nil {
			return "", true, fmt.Errorf("task not found")
		}
		return mcpResourceProjectIDFromC2Session(db, task.SessionID)
	default:
		return "", false, nil
	}
}

func mcpResourceProjectIDFromC2Session(db *database.DB, sessionID string) (string, bool, error) {
	session, err := db.GetC2Session(sessionID)
	if err != nil {
		return "", true, err
	}
	if session == nil {
		return "", true, fmt.Errorf("session not found")
	}
	return mcpResourceProjectID(db, "c2_listener", session.ListenerID)
}

func mcpAuthorizationStrings(args map[string]interface{}, key string) []string {
	values := []string{}
	switch raw := args[key].(type) {
	case []string:
		for _, value := range raw {
			if value = strings.TrimSpace(value); value != "" {
				values = append(values, value)
			}
		}
	case []interface{}:
		for _, item := range raw {
			if value, ok := item.(string); ok {
				if value = strings.TrimSpace(value); value != "" {
					values = append(values, value)
				}
			}
		}
	}
	return values
}

func authorizeProjectTool(ctx context.Context, principal authctx.Principal, db *database.DB, permission string) error {
	if !principal.HasPermission(permission) {
		return fmt.Errorf("missing permission %s", permission)
	}
	conversationID := mcpAuthorizationConversationID(ctx)
	if conversationID == "" || db == nil || !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "conversation", conversationID) {
		return fmt.Errorf("no access to conversation %s", conversationID)
	}
	// projectIDFromConversation also resolves the project through an attached
	// environment, so project-bound tools work in conversations that operate
	// inside an environment without being bound to the project themselves.
	projectID, err := projectIDFromConversation(db, ctx)
	if err != nil {
		return err
	}
	if !db.UserCanAccessResource(principal.UserID, principal.ScopeFor(permission), "project", projectID) {
		return fmt.Errorf("no access to project %s", projectID)
	}
	return nil
}

func mcpAuthorizationConversationID(ctx context.Context) string {
	if id := strings.TrimSpace(agent.ConversationIDFromContext(ctx)); id != "" {
		return id
	}
	return strings.TrimSpace(mcp.MCPConversationIDFromContext(ctx))
}

func mcpAuthorizationString(args map[string]interface{}, key string) string {
	value, _ := args[key].(string)
	return strings.TrimSpace(value)
}
