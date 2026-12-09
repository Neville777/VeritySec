// Package investigation provides domain types and the execution adapter that
// translates approved plan steps into platform tool calls.
package investigation

import (
	"context"
	"fmt"
	"strings"
)

// ToolDispatcher is the platform's tool execution surface. The investigation
// executor calls it without knowing whether the tool is a local binary, an MCP
// server, or a built-in. mcp.Server satisfies this interface.
type ToolDispatcher interface {
	// Dispatch executes a named tool with the given arguments and returns the
	// text result and the execution ID assigned by the platform.
	Dispatch(ctx context.Context, toolName string, args map[string]interface{}) (result string, executionID string, err error)
	// IsRegistered reports whether a tool name is currently available for dispatch.
	IsRegistered(toolName string) bool
}

// StepValidationError is returned by ValidateStep when a plan step cannot be
// dispatched. It carries the reason so callers can record it without executing.
type StepValidationError struct {
	StepKey string
	Reason  string
}

func (e *StepValidationError) Error() string {
	return fmt.Sprintf("plan step %q rejected: %s", e.StepKey, e.Reason)
}

// privilegedTools is the set of platform-governance tools that a generated plan
// must never dispatch directly. The model can propose them, but they are always
// filtered before execution.
var privilegedTools = map[string]bool{
	"investigation_check":  true,
	"investigation_status": true,
	"admin":                true,
	"root":                 true,
}

// ValidateStep checks whether a plan step can be dispatched.
// It does not execute anything — it only checks availability and policy.
func ValidateStep(step PlanStep, dispatcher ToolDispatcher) *StepValidationError {
	tool := strings.TrimSpace(step.Tool)
	if tool == "" {
		return &StepValidationError{StepKey: step.ID, Reason: "step has no tool name"}
	}
	if privilegedTools[strings.ToLower(tool)] {
		return &StepValidationError{StepKey: step.ID, Reason: fmt.Sprintf("tool %q is a platform governance tool and cannot be dispatched by a plan", tool)}
	}
	if dispatcher != nil && !dispatcher.IsRegistered(tool) {
		return &StepValidationError{StepKey: step.ID, Reason: fmt.Sprintf("tool %q is not registered on this platform instance", tool)}
	}
	return nil
}

// ExecuteStep dispatches one approved plan step and returns the execution ID.
// The caller is responsible for updating step status in the database before
// and after this call — this function only does the tool dispatch.
func ExecuteStep(ctx context.Context, step PlanStep, args map[string]interface{}, dispatcher ToolDispatcher) (executionID string, err error) {
	tool := strings.TrimSpace(step.Tool)
	if tool == "" {
		return "", fmt.Errorf("step %q has no tool name", step.ID)
	}
	if ve := ValidateStep(step, dispatcher); ve != nil {
		return "", ve
	}
	_, executionID, err = dispatcher.Dispatch(ctx, tool, args)
	if err != nil {
		return "", fmt.Errorf("step %q dispatch failed: %w", step.ID, err)
	}
	return executionID, nil
}
