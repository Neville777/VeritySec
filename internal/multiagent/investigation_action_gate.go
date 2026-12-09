package multiagent

import (
	"context"
	"fmt"

	"veritysec/internal/database"

	"github.com/cloudwego/eino/compose"
	"github.com/cloudwego/eino/schema"
)

// investigationActionGateMiddleware prevents unbounded tool exploration: after maxActions
// substantive tool executions without a checklist update, the next tool call is refused with a
// platform instruction to record an investigation result. The model cannot bypass this by
// ignoring the prompt.
func investigationActionGateMiddleware(db *database.DB, conversationID string, maxActions int) compose.ToolMiddleware {
	if db == nil || maxActions <= 0 {
		return compose.ToolMiddleware{}
	}
	blocked := func(ctx context.Context, toolName string) string {
		switch toolName {
		case "investigation_check", "investigation_status":
			return ""
		}
		count, inv, err := db.InvestigationActionsSinceCheck(conversationID)
		if err != nil || inv == nil || count < maxActions {
			return ""
		}
		return fmt.Sprintf("ACTION GATE: %d tool executions have occurred since the last investigation update. Call investigation_check now to record a result (pass|fail|inconclusive|not_tested) with evidence, or use investigation_status to inspect the checklist. This tool call was not executed.", count)
	}
	return compose.ToolMiddleware{
		Invokable: func(next compose.InvokableToolEndpoint) compose.InvokableToolEndpoint {
			return func(ctx context.Context, input *compose.ToolInput) (*compose.ToolOutput, error) {
				if input != nil {
					if msg := blocked(ctx, input.Name); msg != "" {
						return &compose.ToolOutput{Result: msg}, nil
					}
				}
				return next(ctx, input)
			}
		},
		Streamable: func(next compose.StreamableToolEndpoint) compose.StreamableToolEndpoint {
			return func(ctx context.Context, input *compose.ToolInput) (*compose.StreamToolOutput, error) {
				if input != nil {
					if msg := blocked(ctx, input.Name); msg != "" {
						return &compose.StreamToolOutput{Result: schema.StreamReaderFromArray([]string{msg})}, nil
					}
				}
				return next(ctx, input)
			}
		},
	}
}
