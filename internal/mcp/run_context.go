package mcp

import (
	"context"
	"strings"
)

// ToolRunRegistry registers the current executionId when a tool starts/ends, so the conversation page's "terminate only the current tool" and the monitor page share the cancel logic.
type ToolRunRegistry interface {
	RegisterRunningTool(conversationID, executionID string)
	UnregisterRunningTool(conversationID, executionID string)
}

// EinoExecuteRunRegistry registers in-flight Eino filesystem executes so "interrupt and continue" can terminate long-running commands such as amass.
type EinoExecuteRunRegistry interface {
	RegisterActiveEinoExecute(conversationID string, cancel context.CancelFunc)
	UnregisterActiveEinoExecute(conversationID string)
	AbortActiveEinoExecute(conversationID, note string) bool
	TakeEinoExecuteAbortNote(conversationID string) string
}

type toolRunRegistryCtxKey struct{}
type einoExecuteRunRegistryCtxKey struct{}
type mcpConversationIDCtxKey struct{}
type mcpExecutionIDCtxKey struct{}
type mcpProjectIDCtxKey struct{}
type mcpParticipantIDCtxKey struct{}
type mcpEnvironmentIDCtxKey struct{}
type resolvedEnvironmentCtxKey struct{}
type completedExecutionsCtxKey struct{}

// WithToolRunRegistry injects the registry into ctx (Eino / native Agent task ctx).
func WithToolRunRegistry(ctx context.Context, reg ToolRunRegistry) context.Context {
	if ctx == nil || reg == nil {
		return ctx
	}
	return context.WithValue(ctx, toolRunRegistryCtxKey{}, reg)
}

// ToolRunRegistryFromContext retrieves the registry (nil if absent).
func ToolRunRegistryFromContext(ctx context.Context) ToolRunRegistry {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(toolRunRegistryCtxKey{}).(ToolRunRegistry)
	return v
}

// WithEinoExecuteRunRegistry injects the Eino execute cancel registry into ctx.
func WithEinoExecuteRunRegistry(ctx context.Context, reg EinoExecuteRunRegistry) context.Context {
	if ctx == nil || reg == nil {
		return ctx
	}
	return context.WithValue(ctx, einoExecuteRunRegistryCtxKey{}, reg)
}

// EinoExecuteRunRegistryFromContext retrieves the Eino execute registry (nil if absent).
func EinoExecuteRunRegistryFromContext(ctx context.Context) EinoExecuteRunRegistry {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(einoExecuteRunRegistryCtxKey{}).(EinoExecuteRunRegistry)
	return v
}

// WithMCPConversationID injects the conversation ID into ctx so it can be associated with executionId inside CallTool.
func WithMCPConversationID(ctx context.Context, conversationID string) context.Context {
	if ctx == nil {
		return nil
	}
	id := strings.TrimSpace(conversationID)
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, mcpConversationIDCtxKey{}, id)
}

// MCPConversationIDFromContext reads the conversation ID.
func MCPConversationIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(mcpConversationIDCtxKey{}).(string)
	return v
}

// WithMCPExecutionID injects the current tool executionId into ctx, so the file name of oversized output saved to disk aligns with it.
func WithMCPExecutionID(ctx context.Context, executionID string) context.Context {
	if ctx == nil {
		return nil
	}
	id := strings.TrimSpace(executionID)
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, mcpExecutionIDCtxKey{}, id)
}

// MCPExecutionIDFromContext reads the current tool executionId.
func MCPExecutionIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(mcpExecutionIDCtxKey{}).(string)
	return v
}

// WithMCPEnvironmentID injects an explicitly authorized environment ID into
// ctx. It is used by direct MCP calls that identify their environment without a
// conversation.
func WithMCPEnvironmentID(ctx context.Context, environmentID string) context.Context {
	if ctx == nil {
		return nil
	}
	id := strings.TrimSpace(environmentID)
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, mcpEnvironmentIDCtxKey{}, id)
}

// MCPEnvironmentIDFromContext reads an explicitly supplied environment ID.
func MCPEnvironmentIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(mcpEnvironmentIDCtxKey{}).(string)
	return v
}

// ResolvedEnvironment is a mutable holder the authorizer fills with the single
// environment a call resolved to, so the execution record can be stamped
// without re-resolving it.
type ResolvedEnvironment struct {
	ID                string
	EgressProfile     string
	EgressVersion     int
	EgressProxy       string
	EgressDNS         string
	EgressBind        string
	EgressProxychains string
	EgressExpectedIPs []string
}

// WithResolvedEnvironment attaches an empty holder for the authorizer.
func WithResolvedEnvironment(ctx context.Context) (context.Context, *ResolvedEnvironment) {
	if ctx == nil {
		ctx = context.Background()
	}
	ref := &ResolvedEnvironment{}
	return context.WithValue(ctx, resolvedEnvironmentCtxKey{}, ref), ref
}

// ResolvedEnvironmentFromContext returns the authorizer's holder, if any.
func ResolvedEnvironmentFromContext(ctx context.Context) *ResolvedEnvironment {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(resolvedEnvironmentCtxKey{}).(*ResolvedEnvironment)
	return v
}

// WithMCPProjectID injects the project ID into ctx, so the reduction/trunc disk paths align with project isolation.
func WithMCPProjectID(ctx context.Context, projectID string) context.Context {
	if ctx == nil {
		return nil
	}
	id := strings.TrimSpace(projectID)
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, mcpProjectIDCtxKey{}, id)
}

// WithMCPParticipantID injects the AI participant (conversation_participants.id) serving this run, so every file
// path derived for the run (workspace, spill, sandbox mount) is private to that participant.
func WithMCPParticipantID(ctx context.Context, participantID string) context.Context {
	if ctx == nil {
		return nil
	}
	id := strings.TrimSpace(participantID)
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, mcpParticipantIDCtxKey{}, id)
}

// MCPParticipantIDFromContext reads the participant id ("" = legacy shared layout).
func MCPParticipantIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(mcpParticipantIDCtxKey{}).(string)
	return v
}

// MCPProjectIDFromContext reads the project ID.
func MCPProjectIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(mcpProjectIDCtxKey{}).(string)
	return v
}

func notifyToolRunBegin(ctx context.Context, executionID string) {
	reg := ToolRunRegistryFromContext(ctx)
	if reg == nil {
		return
	}
	conv := MCPConversationIDFromContext(ctx)
	if conv == "" || strings.TrimSpace(executionID) == "" {
		return
	}
	reg.RegisterRunningTool(conv, executionID)
}

func notifyToolRunEnd(ctx context.Context, executionID string) {
	reg := ToolRunRegistryFromContext(ctx)
	if reg == nil {
		return
	}
	conv := MCPConversationIDFromContext(ctx)
	if conv == "" || strings.TrimSpace(executionID) == "" {
		return
	}
	reg.UnregisterRunningTool(conv, executionID)
}

// CompletedExecution identifies a tool call that already finished in a prior run.
type CompletedExecution struct {
	ExecutionID string
	ToolName    string
}

// WithCompletedExecutions attaches the set of already-completed tool executions
// to ctx so CallTool can hard-block re-execution instead of relying on prompt
// instructions alone.
func WithCompletedExecutions(ctx context.Context, completed []CompletedExecution) context.Context {
	if ctx == nil || len(completed) == 0 {
		return ctx
	}
	set := make(map[string]string, len(completed))
	for _, c := range completed {
		set[c.ExecutionID] = c.ToolName
	}
	return context.WithValue(ctx, completedExecutionsCtxKey{}, set)
}

// CompletedExecutionsFromContext returns the execution-ID→tool-name map (nil if absent).
func CompletedExecutionsFromContext(ctx context.Context) map[string]string {
	if ctx == nil {
		return nil
	}
	v, _ := ctx.Value(completedExecutionsCtxKey{}).(map[string]string)
	return v
}

// IsCompletedToolName reports whether toolName matches any completed execution.
func IsCompletedToolName(ctx context.Context, toolName string) (executionID string, blocked bool) {
	m := CompletedExecutionsFromContext(ctx)
	for eid, tn := range m {
		if tn == toolName {
			return eid, true
		}
	}
	return "", false
}

type mcpActingParticipantIDCtxKey struct{}

// WithMCPActingParticipantID injects the AI participant (conversation_participants.id) that is acting in this run,
// whatever its role or phase. Unlike WithMCPParticipantID (which scopes FILE paths and is only set for runs that have
// file tools), this identifies WHO is acting, for authorization-sensitive features such as delegation.
func WithMCPActingParticipantID(ctx context.Context, participantID string) context.Context {
	if ctx == nil {
		return nil
	}
	id := strings.TrimSpace(participantID)
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, mcpActingParticipantIDCtxKey{}, id)
}

// MCPActingParticipantIDFromContext returns the acting participant id ("" when none).
func MCPActingParticipantIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(mcpActingParticipantIDCtxKey{}).(string)
	return v
}
