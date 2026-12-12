package app

import (
	"context"
	"fmt"

	"veritysec/internal/agent"
	"veritysec/internal/einomcp"
	"veritysec/internal/handler"
	"veritysec/internal/modelready"
	"veritysec/internal/project"
)

// newModelWorkloadBuilder returns the builder behind the readiness compatibility check. It
// reuses the single-agent runner's own sources: the system instruction from
// Agent.EinoSingleAgentSystemInstruction and the tool schemas from Agent.ToolsForRole bridged
// through einomcp (the same tool.Info the model sees). No tool is ever invoked.
func newModelWorkloadBuilder(ag *agent.Agent) handler.ModelWorkloadBuilder {
	return func(ctx context.Context, orchestration string) (*modelready.Workload, error) {
		if ag == nil {
			return nil, fmt.Errorf("agent not initialised")
		}
		defs := ag.ToolsForRole(nil)
		tools, err := einomcp.ToolsFromDefinitionsWithScope(ag, &einomcp.ConversationHolder{}, defs, nil, nil, nil, "readiness-probe", nil, nil)
		if err != nil {
			return nil, err
		}
		w := &modelready.Workload{
			Mode:   orchestration,
			System: project.AppendSystemPromptBlock(ag.EinoSingleAgentSystemInstruction(), ""),
		}
		for _, t := range tools {
			info, err := t.Info(ctx)
			if err != nil {
				return nil, err
			}
			w.ToolInfos = append(w.ToolInfos, info)
		}
		for _, d := range defs {
			w.OpenAITools = append(w.OpenAITools, d)
		}
		return w, nil
	}
}
