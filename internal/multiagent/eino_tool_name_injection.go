package multiagent

import (
	"context"
	"strings"

	"github.com/cloudwego/eino/components/tool"
)

// injectToolNamesOnlyInstruction prepends a compact tool-name-only section into
// the system instruction so the model can reference current callable names.
// toolSearchMiddlewareActive must be true when prependEinoMiddlewares mounted toolsearch (dynamic tools); do not infer this
// by scanning tool names — tool_search is injected by middleware and is usually absent from the pre-split tools list.
// skipToolNameList suppresses the per-name enumeration in the system prompt; the tool_search usage rules
// and shell guidance are still emitted. Use this when the provider already receives the tool list via
// another channel (e.g. the toolsearch middleware's <available-deferred-tools> user message) to avoid
// sending offensive security tool names twice and triggering safety filters.
func injectToolNamesOnlyInstruction(ctx context.Context, instruction string, tools []tool.BaseTool, toolSearchMiddlewareActive, skipToolNameList bool) string {
	names := collectToolNames(ctx, tools)
	if len(names) == 0 {
		return strings.TrimSpace(instruction)
	}
	hasToolSearch := toolSearchMiddlewareActive
	if !hasToolSearch {
		for _, n := range names {
			if strings.EqualFold(strings.TrimSpace(n), "tool_search") {
				hasToolSearch = true
				break
			}
		}
	}

	var sb strings.Builder
	listNames := !skipToolNameList && !hasToolSearch
	if listNames {
		sb.WriteString("The following is the tool name index bound to the current session (names only, no parameter JSON Schema).\n")
		for _, name := range names {
			sb.WriteString("- ")
			sb.WriteString(name)
			sb.WriteByte('\n')
		}
		sb.WriteString("\n")
	}
	sb.WriteString("Usage rules:\n")
	if hasToolSearch {
		sb.WriteString("1) Only a small set of tool definitions is resident. Deferred tools must be loaded with tool_search before use; do not guess parameters for a tool whose schema you have not seen.\n")
		sb.WriteString("2) tool_search takes {\"query\": string, \"max_results\": int?}. Query modes: \"catalog\" for categories, \"category:<name> <keywords>\" to find tools in a category, plain keywords, or \"select:<tool1,tool2>\" for exact names.\n")
		sb.WriteString("3) Tools returned by tool_search become callable on the next turn. At most 12 dynamic tools stay loaded; older ones are evicted and can be reselected.\n")
		sb.WriteString("4) The deferred tool catalog is provided in the conversation context. Do not invent non-existent tool names.\n\n")
	} else if listNames {
		sb.WriteString("1) The table above is only a name index and contains no parameter definitions. Do not guess parameter names, types, enum values, or whether they are required.\n")
		sb.WriteString("2) Before calling a specific tool, confirm its parameter requirements (based on the tool definitions in the current request); when unsure, clarify before calling.\n")
		sb.WriteString("3) Do not invent non-existent tool names.\n\n")
	} else {
		sb.WriteString("1) Do not guess parameter names, types, enum values, or whether they are required.\n")
		sb.WriteString("2) Do not invent non-existent tool names.\n\n")
	}
	if s := strings.TrimSpace(injectShellToolGuidance("", names)); s != "" {
		sb.WriteString(s)
		sb.WriteString("\n\n")
	}
	if s := strings.TrimSpace(instruction); s != "" {
		sb.WriteString(s)
	}
	return sb.String()
}

func collectToolNames(ctx context.Context, tools []tool.BaseTool) []string {
	if len(tools) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(tools))
	out := make([]string, 0, len(tools))
	for _, t := range tools {
		if t == nil {
			continue
		}
		info, err := t.Info(ctx)
		if err != nil || info == nil {
			continue
		}
		name := strings.TrimSpace(info.Name)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, name)
	}
	return out
}
