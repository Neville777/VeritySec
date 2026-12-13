package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"veritysec/internal/mcp/builtin"
)

const (
	defaultExecutionWaitTimeout = 60 * time.Second
	maxExecutionWaitTimeout     = 10 * time.Minute
	defaultPartialPreviewBytes  = 4096
	maxPartialPreviewBytes      = 64 * 1024
)

// RegisterExecutionControlTools exposes execution handle operations to Eino as
// ordinary MCP tools. This keeps the agent loop native: the model calls a tool,
// receives a bounded result, and may call wait_tool_execution again if needed.
func RegisterExecutionControlTools(server *Server, external *ExternalMCPManager) {
	if server == nil {
		return
	}

	server.RegisterTool(Tool{
		Name:             builtin.ToolGetToolExecution,
		Description:      "Query the current status, results, and errors of a tool execution by its execution UUID. After an external MCP tool wait times out, use the execution_id to keep checking progress. chatcmpl-tool-*/call_* values are reducer file names, not execution IDs; if unsure, call environment_activity and use a returned UUID.",
		ShortDescription: "Query background tool execution status",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"execution_id":             map[string]interface{}{"type": "string", "description": "Tool execution ID"},
				"include_partial_output":   map[string]interface{}{"type": "boolean", "description": "Whether to return a tail preview of output already produced while running; default true"},
				"partial_output_max_bytes": map[string]interface{}{"type": "number", "description": "Maximum bytes of partial_output to return; default 4096, maximum 65536"},
			},
			"required": []string{"execution_id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*ToolResult, error) {
		id := stringArg(args, "execution_id")
		if id == "" {
			return textToolResult("execution_id is required", true), nil
		}
		exec := lookupToolExecution(server, external, id)
		if exec == nil {
			return textToolResult(executionNotFoundMessage(server, ctx, id), true), nil
		}
		return textToolResult(formatExecutionForModel(exec, executionFormatOptionsFromArgs(args)), false), nil
	})

	server.RegisterTool(Tool{
		Name:             builtin.ToolWaitToolExecution,
		Description:      "Continue waiting for a background tool execution to complete. Each wait is capped by timeout_seconds; if it has not completed yet, the current status is returned and the model can call again later.",
		ShortDescription: "Bounded wait for background tool execution",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"execution_id":             map[string]interface{}{"type": "string", "description": "Tool execution ID"},
				"timeout_seconds":          map[string]interface{}{"type": "number", "description": "Maximum seconds to wait this time; default 60, maximum 600"},
				"include_partial_output":   map[string]interface{}{"type": "boolean", "description": "Whether to return a tail preview of output already produced while running; default true"},
				"partial_output_max_bytes": map[string]interface{}{"type": "number", "description": "Maximum bytes of partial_output to return; default 4096, maximum 65536"},
			},
			"required": []string{"execution_id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*ToolResult, error) {
		id := stringArg(args, "execution_id")
		if id == "" {
			return textToolResult("execution_id is required", true), nil
		}
		wait := durationSecondsArg(args, "timeout_seconds", defaultExecutionWaitTimeout, maxExecutionWaitTimeout)
		snap, err := waitToolExecutionSnapshot(ctx, server, external, id, wait)
		if err != nil && !errors.Is(err, ErrExecutionWaitTimeout) {
			if strings.Contains(err.Error(), "no rows") || strings.Contains(err.Error(), "not found") {
				return textToolResult("execution_id not found: "+id+" is not in tool_executions", true), nil
			}
			return textToolResult("Failed to wait for execution: "+err.Error(), true), nil
		}
		if snap == nil || snap.Execution == nil {
			return textToolResult(executionNotFoundMessage(server, ctx, id), true), nil
		}
		body := formatExecutionForModel(snap.Execution, executionFormatOptionsFromArgs(args))
		if errors.Is(err, ErrExecutionWaitTimeout) {
			body += "\n\nThis wait has reached timeout_seconds; the execution above has still not completed. You may keep waiting, cancel it, or take another approach."
		}
		return textToolResult(body, false), nil
	})

	server.RegisterTool(Tool{
		Name:             builtin.ToolCancelToolExecution,
		Description:      "Cancel a background tool execution. Used when an external MCP tool runs too long, was called by mistake, or the user asks to stop it.",
		ShortDescription: "Cancel background tool execution",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"execution_id": map[string]interface{}{"type": "string", "description": "Tool execution ID"},
				"reason":       map[string]interface{}{"type": "string", "description": "Cancellation reason, optional; written into the termination note"},
			},
			"required": []string{"execution_id"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*ToolResult, error) {
		id := stringArg(args, "execution_id")
		if id == "" {
			return textToolResult("execution_id is required", true), nil
		}
		reason := stringArg(args, "reason")
		if server.CancelToolExecutionWithNote(id, reason) {
			return textToolResult("Requested cancellation of internal tool execution: "+id, false), nil
		}
		if external != nil && external.CancelToolExecutionWithNote(id, reason) {
			return textToolResult("Requested cancellation of external MCP execution: "+id, false), nil
		}
		return textToolResult("No running execution found, or the execution has already ended: "+id, true), nil
	})
}

func waitToolExecutionSnapshot(ctx context.Context, server *Server, external *ExternalMCPManager, id string, wait time.Duration) (*ExecutionSnapshot, error) {
	if server != nil && server.executionService != nil && server.executionService.getEntry(id) != nil {
		return server.executionService.Wait(ctx, id, wait)
	}
	if external != nil && external.executionService != nil && external.executionService.getEntry(id) != nil {
		return external.executionService.Wait(ctx, id, wait)
	}
	if server != nil && server.executionService != nil {
		if snap, err := server.executionService.Get(id); err == nil {
			return snap, nil
		}
	}
	if external != nil && external.executionService != nil {
		return external.executionService.Get(id)
	}
	exec := lookupToolExecution(server, external, id)
	if exec == nil {
		return nil, fmt.Errorf("execution not found: %s", id)
	}
	return &ExecutionSnapshot{Execution: exec}, nil
}

func lookupToolExecution(server *Server, external *ExternalMCPManager, id string) *ToolExecution {
	if server != nil {
		if exec, ok := server.GetExecution(id); ok && exec != nil {
			return exec
		}
	}
	if external != nil {
		if exec, ok := external.GetExecution(id); ok && exec != nil {
			return exec
		}
	}
	if server != nil && server.storage != nil {
		if exec, err := server.storage.GetToolExecution(id); err == nil && exec != nil {
			return exec
		}
	}
	return nil
}

// executionNotFoundMessage turns a miss into a one-step recovery: reducer file
// names are called out, and real completed execution IDs are offered instead.
func executionNotFoundMessage(server *Server, ctx context.Context, id string) string {
	msg := "execution_id not found: " + id
	base := strings.TrimSpace(id)
	if i := strings.LastIndexAny(base, "/\\"); i >= 0 {
		base = base[i+1:]
	}
	if strings.HasPrefix(base, "chatcmpl-tool-") || strings.HasPrefix(base, "call_") || strings.HasPrefix(base, "call-") {
		msg += ". " + base + " is a reducer file name, not an execution ID"
	}
	if server == nil || server.storage == nil {
		return msg
	}
	conversationID := MCPConversationIDFromContext(ctx)
	execs, err := server.storage.LoadToolExecutions()
	if err != nil {
		return msg
	}
	sort.Slice(execs, func(i, j int) bool { return execs[i].StartTime.After(execs[j].StartTime) })
	hinted := make([]string, 0, 5)
	for _, exec := range execs {
		if exec == nil || exec.Status != "completed" || exec.ID == id {
			continue
		}
		if conversationID != "" && exec.ConversationID != conversationID {
			continue
		}
		hinted = append(hinted, exec.ID+" ("+exec.ToolName+")")
		if len(hinted) == 5 {
			break
		}
	}
	if len(hinted) == 0 {
		return msg
	}
	return msg + ". Recent completed executions in this conversation: " + strings.Join(hinted, ", ") + ". Use one of these UUIDs."
}

type executionFormatOptions struct {
	includePartialOutput bool
	partialMaxBytes      int
}

func executionFormatOptionsFromArgs(args map[string]interface{}) executionFormatOptions {
	includePartial := true
	if raw, ok := args["include_partial_output"]; ok {
		if b, ok := raw.(bool); ok {
			includePartial = b
		} else if s := strings.TrimSpace(fmt.Sprint(raw)); s != "" {
			includePartial = strings.EqualFold(s, "true") || s == "1" || strings.EqualFold(s, "yes")
		}
	}
	maxBytes := intArg(args, "partial_output_max_bytes", defaultPartialPreviewBytes, maxPartialPreviewBytes)
	return executionFormatOptions{includePartialOutput: includePartial, partialMaxBytes: maxBytes}
}

func formatExecutionForModel(exec *ToolExecution, opts executionFormatOptions) string {
	if exec == nil {
		return "execution: null"
	}
	payload := map[string]interface{}{
		"execution_id": exec.ID,
		"tool":         exec.ToolName,
		"status":       exec.Status,
		"started_at":   exec.StartTime.Format(time.RFC3339),
	}
	if exec.EndTime != nil {
		payload["ended_at"] = exec.EndTime.Format(time.RFC3339)
	}
	if exec.Duration > 0 {
		payload["duration"] = exec.Duration.String()
	}
	if exec.Error != "" {
		payload["error"] = exec.Error
	}
	if exec.Result != nil {
		payload["result"] = ToolResultPlainText(exec.Result)
		payload["is_error"] = exec.Result.IsError
		if exec.Result.Blocked {
			payload["blocked"] = true
		}
	}
	if opts.includePartialOutput && exec.PartialOutput != "" {
		partial := tailStringBytes(exec.PartialOutput, opts.partialMaxBytes)
		payload["partial_output"] = partial
		payload["partial_output_bytes"] = exec.PartialOutputBytes
		payload["partial_output_truncated"] = exec.PartialOutputTruncated || len([]byte(partial)) < len([]byte(exec.PartialOutput))
		if exec.PartialOutputUpdatedAt != nil {
			payload["partial_output_updated_at"] = exec.PartialOutputUpdatedAt.Format(time.RFC3339)
		}
	}
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Sprintf("execution_id: %s\nstatus: %s\nerror: %s", exec.ID, exec.Status, exec.Error)
	}
	return string(b)
}

func tailStringBytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = defaultPartialPreviewBytes
	}
	b := []byte(s)
	if len(b) <= maxBytes {
		return s
	}
	return string(b[len(b)-maxBytes:])
}

func textToolResult(text string, isErr bool) *ToolResult {
	return &ToolResult{Content: []Content{{Type: "text", Text: text}}, IsError: isErr}
}

func stringArg(args map[string]interface{}, key string) string {
	if args == nil {
		return ""
	}
	raw, ok := args[key]
	if !ok || raw == nil {
		return ""
	}
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func durationSecondsArg(args map[string]interface{}, key string, def, max time.Duration) time.Duration {
	if args == nil {
		return def
	}
	var seconds float64
	switch v := args[key].(type) {
	case int:
		seconds = float64(v)
	case int64:
		seconds = float64(v)
	case float64:
		seconds = v
	case json.Number:
		f, _ := v.Float64()
		seconds = f
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(v), 64)
		seconds = f
	}
	if seconds <= 0 {
		return def
	}
	d := time.Duration(seconds * float64(time.Second))
	if max > 0 && d > max {
		return max
	}
	return d
}

func intArg(args map[string]interface{}, key string, def, max int) int {
	if args == nil {
		return def
	}
	var n int
	switch v := args[key].(type) {
	case int:
		n = v
	case int64:
		n = int(v)
	case float64:
		n = int(v)
	case json.Number:
		i, _ := v.Int64()
		n = int(i)
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(v))
		n = i
	}
	if n <= 0 {
		return def
	}
	if max > 0 && n > max {
		return max
	}
	return n
}
