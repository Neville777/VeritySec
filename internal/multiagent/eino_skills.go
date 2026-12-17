package multiagent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"veritysec/internal/config"
	"veritysec/internal/einomcp"
	"veritysec/internal/mcp"
	"veritysec/internal/security"
	"veritysec/internal/tooloutput"

	localbk "github.com/cloudwego/eino-ext/adk/backend/local"
	"github.com/cloudwego/eino/adk"
	fsbackend "github.com/cloudwego/eino/adk/filesystem"
	"github.com/cloudwego/eino/adk/middlewares/filesystem"
	"github.com/cloudwego/eino/adk/middlewares/skill"
	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

func prepareEinoAgenticSkills(
	ctx context.Context,
	skillsDir string,
	ma *config.MultiAgentConfig,
	logger *zap.Logger,
) (loc *localbk.Local, skillMW adk.TypedChatModelAgentMiddleware[*schema.AgenticMessage], fsTools bool, skillsRoot string, err error) {
	if ma == nil {
		return nil, nil, false, "", nil
	}
	needLocalBackend := ma.EinoMiddleware.ReductionEnable
	newLocalBackend := func() (*localbk.Local, error) {
		backend, backendErr := localbk.NewBackend(ctx, &localbk.Config{})
		if backendErr != nil {
			return nil, fmt.Errorf("eino local backend: %w", backendErr)
		}
		return backend, nil
	}
	if ma.EinoSkills.Disable {
		if !needLocalBackend {
			return nil, nil, false, "", nil
		}
		loc, err = newLocalBackend()
		return loc, nil, false, "", err
	}
	root := strings.TrimSpace(skillsDir)
	if root == "" {
		if logger != nil {
			logger.Warn("eino agentic skills: skills_dir empty, skip")
		}
		if !needLocalBackend {
			return nil, nil, false, "", nil
		}
		loc, err = newLocalBackend()
		return loc, nil, false, "", err
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, false, "", fmt.Errorf("skills_dir abs: %w", err)
	}
	if st, err := os.Stat(abs); err != nil || !st.IsDir() {
		if logger != nil {
			logger.Warn("eino agentic skills: directory missing, skip", zap.String("dir", abs), zap.Error(err))
		}
		if !needLocalBackend {
			return nil, nil, false, "", nil
		}
		loc, err = newLocalBackend()
		return loc, nil, false, "", err
	}

	loc, err = newLocalBackend()
	if err != nil {
		return nil, nil, false, "", err
	}

	skillBE, err := skill.NewBackendFromFilesystem(ctx, &skill.BackendFromFilesystemConfig{
		Backend: loc,
		BaseDir: abs,
	})
	if err != nil {
		return nil, nil, false, "", fmt.Errorf("eino agentic skill filesystem backend: %w", err)
	}

	sc := &skill.TypedConfig[*schema.AgenticMessage]{Backend: skillBE}
	if name := strings.TrimSpace(ma.EinoSkills.SkillToolName); name != "" {
		sc.SkillToolName = &name
	}
	sc.CustomToolDescription = compactSkillToolDescription
	skillMW, err = skill.NewTyped[*schema.AgenticMessage](ctx, sc)
	if err != nil {
		return nil, nil, false, "", fmt.Errorf("eino agentic skill middleware: %w", err)
	}

	fsTools = ma.EinoSkills.EinoSkillFilesystemToolsEffective()
	return loc, skillMW, fsTools, abs, nil
}

// compactSkillToolDescription keeps every skill name discoverable without resending each
// skill's full description on every model call.
func compactSkillToolDescription(_ context.Context, skills []skill.FrontMatter) string {
	names := make([]string, 0, len(skills))
	for _, s := range skills {
		if n := strings.TrimSpace(s.Name); n != "" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return "Load a skill's instructions by name; read the returned SKILL.md before acting. Available skills: " +
		strings.Join(names, ", ")
}

func subAgentAgenticFilesystemMiddleware(
	ctx context.Context,
	loc fsbackend.Backend,
	invokeNotify *einomcp.ToolInvokeNotifyHolder,
	einoAgentName string,
	conversationID string,
	projectID string,
	reductionRootDir string,
	toolMaxBytes int,
	binder *MCPExecutionBinder,
	beginMonitor func(toolCallID, command string) string,
	appendPartialMonitor func(executionID, toolCallID, chunk string),
	registerCancelMonitor func(executionID string, cancel context.CancelFunc),
	unregisterCancelMonitor func(executionID string),
	finishMonitor func(executionID, toolCallID, command, stdout string, success bool, invokeErr error),
	toolTimeoutMinutes int,
	toolWaitTimeoutSeconds int,
	shellNoOutputTimeoutSec int,
	outputChunk func(toolName, toolCallID, chunk string),
) (adk.TypedChatModelAgentMiddleware[*schema.AgenticMessage], error) {
	if loc == nil {
		return nil, nil
	}
	mw, err := filesystem.NewTyped[*schema.AgenticMessage](ctx, &filesystem.MiddlewareConfig{
		Backend: loc,
		// Compact descriptions keep the always-visible filesystem schemas small; every parameter
		// and operation stays exactly as the backend implements it.
		LsToolConfig:       &filesystem.ToolConfig{Desc: stringPtr("List directory entries.")},
		ReadFileToolConfig: &filesystem.ToolConfig{Desc: stringPtr("Read a text file. Use offset/limit for large files.")},
		WriteFileToolConfig: &filesystem.ToolConfig{
			Desc: stringPtr("Write a file, creating or overwriting it."),
		},
		EditFileToolConfig: &filesystem.ToolConfig{
			Desc: stringPtr("Replace an exact string in a file."),
		},
		GlobToolConfig: &filesystem.ToolConfig{Desc: stringPtr("Find files by glob pattern.")},
		GrepToolConfig: &filesystem.ToolConfig{Desc: stringPtr("Search file contents by pattern.")},
		StreamingShell: &einoStreamingShellWrap{
			inner:                   security.NewEinoStreamingShell(),
			invokeNotify:            invokeNotify,
			einoAgentName:           strings.TrimSpace(einoAgentName),
			outputChunk:             outputChunk,
			beginMonitor:            beginMonitor,
			appendPartialMonitor:    appendPartialMonitor,
			registerCancelMonitor:   registerCancelMonitor,
			unregisterCancelMonitor: unregisterCancelMonitor,
			finishMonitor:           finishMonitor,
			toolTimeoutMinutes:      toolTimeoutMinutes,
			toolWaitTimeoutSeconds:  toolWaitTimeoutSeconds,
			shellNoOutputTimeoutSec: shellNoOutputTimeoutSec,
		},
	})
	if err != nil {
		return nil, err
	}
	return &einoAgenticFilesystemToolMiddleware{
		TypedChatModelAgentMiddleware: mw,
		conversationID:                conversationID,
		projectID:                     projectID,
		participantID:                 mcp.MCPParticipantIDFromContext(ctx),
		reductionRootDir:              reductionRootDir,
		toolMaxBytes:                  toolMaxBytes,
		binder:                        binder,
	}, nil
}

func stringPtr(s string) *string { return &s }

type einoAgenticFilesystemToolMiddleware struct {
	adk.TypedChatModelAgentMiddleware[*schema.AgenticMessage]
	conversationID   string
	projectID        string
	participantID    string
	reductionRootDir string
	toolMaxBytes     int
	binder           *MCPExecutionBinder
}

// BeforeAgent compacts the execute tool description. The filesystem middleware does not expose a
// description override for execute, and its default description is over 2 KB on every call.
func (m *einoAgenticFilesystemToolMiddleware) BeforeAgent(ctx context.Context, runCtx *adk.ChatModelAgentContext) (context.Context, *adk.ChatModelAgentContext, error) {
	ctx, out, err := m.TypedChatModelAgentMiddleware.BeforeAgent(ctx, runCtx)
	if err != nil || out == nil {
		return ctx, out, err
	}
	compact := *out
	compact.Tools = append([]tool.BaseTool(nil), out.Tools...)
	for i, tl := range compact.Tools {
		if tl == nil {
			continue
		}
		info, infoErr := tl.Info(ctx)
		if infoErr == nil && info != nil && strings.EqualFold(info.Name, "execute") {
			compact.Tools[i] = &descOverrideTool{BaseTool: tl, desc: "Run a shell command; returns stdout, stderr and exit code."}
		}
	}
	return ctx, &compact, nil
}

type descOverrideTool struct {
	tool.BaseTool
	desc string
}

var (
	_ tool.InvokableTool  = (*descOverrideTool)(nil)
	_ tool.StreamableTool = (*descOverrideTool)(nil)
)

func (d *descOverrideTool) Info(ctx context.Context) (*schema.ToolInfo, error) {
	info, err := d.BaseTool.Info(ctx)
	if err != nil || info == nil {
		return info, err
	}
	cp := *info
	cp.Desc = d.desc
	return &cp, nil
}

func (d *descOverrideTool) InvokableRun(ctx context.Context, argumentsInJSON string, opts ...tool.Option) (string, error) {
	if invokable, ok := d.BaseTool.(tool.InvokableTool); ok {
		return invokable.InvokableRun(ctx, argumentsInJSON, opts...)
	}
	if streamable, ok := d.BaseTool.(tool.StreamableTool); ok {
		sr, err := streamable.StreamableRun(ctx, argumentsInJSON, opts...)
		if err != nil {
			return "", err
		}
		var sb strings.Builder
		for {
			chunk, recvErr := sr.Recv()
			if recvErr != nil {
				break
			}
			sb.WriteString(chunk)
		}
		return sb.String(), nil
	}
	return "", fmt.Errorf("wrapped tool %T is not invokable", d.BaseTool)
}

func (d *descOverrideTool) StreamableRun(ctx context.Context, argumentsInJSON string, opts ...tool.Option) (*schema.StreamReader[string], error) {
	if streamable, ok := d.BaseTool.(tool.StreamableTool); ok {
		return streamable.StreamableRun(ctx, argumentsInJSON, opts...)
	}
	return nil, fmt.Errorf("tool is not streamable")
}

func (m *einoAgenticFilesystemToolMiddleware) WrapInvokableToolCall(ctx context.Context, endpoint adk.InvokableToolCallEndpoint, tCtx *adk.ToolContext) (adk.InvokableToolCallEndpoint, error) {
	wrapped, err := m.TypedChatModelAgentMiddleware.WrapInvokableToolCall(ctx, endpoint, tCtx)
	if err != nil {
		return nil, err
	}
	if tCtx == nil || !isBuiltinEinoADKFilesystemToolName(tCtx.Name) {
		return wrapped, nil
	}
	return func(ctx context.Context, argumentsInJSON string, opts ...tool.Option) (string, error) {
		args := parseToolArgumentsObject(argumentsInJSON)
		if len(args) > 0 && m.binder != nil {
			m.binder.BindArguments(tCtx.CallID, args)
		}
		result, runErr := wrapped(ctx, argumentsInJSON, opts...)
		if runErr != nil {
			return result, runErr
		}
		return m.boundToolResult(tCtx.Name, tCtx.CallID, result), nil
	}, nil
}

func (m *einoAgenticFilesystemToolMiddleware) boundToolResult(toolName, toolCallID, result string) string {
	if m == nil || m.toolMaxBytes <= 0 {
		return result
	}
	if strings.EqualFold(strings.TrimSpace(toolName), "read_file") {
		// read_file is a retrieval tool: the target already exists on disk, so bound it in place
		// instead of spilling it into a new pointer (which made every re-read create another pointer).
		return boundReadFileToolResult(readFilePathArg(m.binder.Arguments(toolCallID)), result, m.toolMaxBytes,
			tooloutput.ParticipantSessionRoots(m.reductionRootDir, m.projectID, m.conversationID, m.participantID)...)
	}
	if len(result) <= m.toolMaxBytes {
		return result
	}
	return tooloutput.BoundWithSpill(result, m.toolMaxBytes, tooloutput.SpillOpts{
		RootDir:        m.reductionRootDir,
		ProjectID:      m.projectID,
		ConversationID: m.conversationID,
		ParticipantID:  m.participantID,
		ExecutionID:    toolCallID,
	})
}

func parseToolArgumentsObject(raw string) map[string]interface{} {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "{}" || raw == "null" {
		return nil
	}
	var args map[string]interface{}
	if err := json.Unmarshal([]byte(raw), &args); err != nil || len(args) == 0 {
		return nil
	}
	return args
}

// agentToolTimeoutMinutes returns agent.tool_timeout_minutes (consistent with executeToolViaMCP); 0 when cfg is nil.
func agentToolTimeoutMinutes(cfg *config.Config) int {
	if cfg == nil {
		return 0
	}
	return cfg.Agent.ToolTimeoutMinutes
}

func agentToolWaitTimeoutSeconds(cfg *config.Config) int {
	if cfg == nil {
		return 0
	}
	return cfg.Agent.ToolWaitTimeoutSeconds
}

// agentShellNoOutputTimeoutSeconds: 0 = default 300s (5 minutes); -1 = disabled; >0 = custom seconds.
func agentShellNoOutputTimeoutSeconds(cfg *config.Config) int {
	if cfg == nil {
		return 300
	}
	v := cfg.Agent.ShellNoOutputTimeoutSeconds
	if v < 0 {
		return 0
	}
	if v == 0 {
		return 300
	}
	return v
}
