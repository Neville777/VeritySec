package investigation

import (
	"context"

	"veritysec/internal/mcp"
)

// MCPDispatcher wraps an mcp.Server so it satisfies ToolDispatcher.
// It is the only place investigation/executor.go couples to the MCP layer.
type MCPDispatcher struct {
	Server *mcp.Server
}

func (d *MCPDispatcher) Dispatch(ctx context.Context, toolName string, args map[string]interface{}) (string, string, error) {
	if d.Server == nil {
		return "", "", nil
	}
	result, executionID, err := d.Server.CallTool(ctx, toolName, args)
	if err != nil {
		return "", executionID, err
	}
	return mcp.ToolResultPlainText(result), executionID, nil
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
