package investigation

import (
	"context"
	"strings"

	"veritysec/internal/database"
	"veritysec/internal/mcp"

	"go.uber.org/zap"
)

// MCPDispatcher wraps an mcp.Server so it satisfies ToolDispatcher.
// When a DB is provided it installs an OnDone callback on each tool call that
// immediately reconciles the owning plan step — so recovery does not depend
// solely on startup reconciliation or manual invocation.
type MCPDispatcher struct {
	Server *mcp.Server
	DB     *database.DB
	Logger *zap.Logger
}

func (d *MCPDispatcher) Dispatch(ctx context.Context, toolName string, args map[string]interface{}) (string, string, error) {
	if d.Server == nil {
		return "", "", nil
	}
	result, executionID, err := d.Server.CallTool(ctx, toolName, args)
	if err != nil {
		// Attempt reconciliation even on error — the execution record may already exist.
		d.reconcileStep(executionID)
		return "", executionID, err
	}
	d.reconcileStep(executionID)
	return mcp.ToolResultPlainText(result), executionID, nil
}

// reconcileStep looks up the plan step that owns executionID and immediately
// transitions it based on the execution's current status. This is the
// completion-callback path: it fires synchronously after CallTool returns,
// before the handler updates the step status, providing a fast-path that
// avoids leaving the step in running state until the next startup or manual call.
func (d *MCPDispatcher) reconcileStep(executionID string) {
	if d.DB == nil || strings.TrimSpace(executionID) == "" {
		return
	}
	step, err := d.DB.GetPlanStepByExecutionID(executionID)
	if err != nil || step == nil {
		return // no step owns this execution — normal for non-plan tool calls
	}
	// ReconcileRunningSteps handles the status check and guarded transition.
	_, _ = d.DB.ReconcileRunningSteps(step.InvestigationID)
}

func (d *MCPDispatcher) IsRegistered(toolName string) bool {
	if d.Server == nil {
		return false
	}
	for _, t := range d.Server.GetAllTools() {
		if t.Name == toolName {
			return true
		}
	}
	return false
}
