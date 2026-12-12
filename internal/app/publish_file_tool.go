package app

import (
	"context"
	"encoding/json"
	"strings"

	"veritysec/internal/audit"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/multiagent"
)

// PublishFileToolName is the builtin tool a participant uses to copy a file from its private workspace to shared/.
const PublishFileToolName = "publish_file"

// registerPublishFileTool registers publish_file. It is part of the default tool set; roles with an explicit tool
// allowlist (environment-continuity, light-chat) never list it, and a run without a participant workspace (light
// phase, roles with framework tools disabled, legacy runs) is refused by the publisher.
func registerPublishFileTool(mcpServer *mcp.Server, db *database.DB, auditSvc *audit.Service, cfg *config.Config) {
	result := func(v interface{}, isErr bool) *mcp.ToolResult {
		b, _ := json.MarshalIndent(v, "", "  ")
		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: string(b)}}, IsError: isErr}
	}
	tool := mcp.Tool{
		Name: PublishFileToolName,
		Description: `Publish a file from your private workspace to the conversation's shared directory (shared/), where every AI participant can read it. Your private workspace is invisible to other participants; this is the only way to hand them a file.
Actions: "publish" (default) copies the file (your original stays in place) and records who published it, its SHA-256 and size in shared/PROVENANCE.json; "list" shows what has been published. You can re-publish your own file under the same name; you cannot overwrite a file another participant published. Credentials, keys, databases and files outside your workspace are refused.`,
		ShortDescription: "Copy a file from your private workspace to the shared directory",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"action": map[string]interface{}{"type": "string", "enum": []string{"publish", "list"}, "description": "publish (default) or list."},
				"path":   map[string]interface{}{"type": "string", "description": "File to publish: relative to your private workspace, or an absolute path inside it."},
				"name":   map[string]interface{}{"type": "string", "description": "Optional name in shared/ (single file name). Default: the file's own name."},
			},
		},
	}
	pub := &multiagent.WorkspacePublisher{
		Label: func(pid string) string {
			if db == nil {
				return ""
			}
			p, err := db.GetParticipant(pid)
			if err != nil || p == nil {
				return ""
			}
			if p.ChannelName != "" {
				return p.Model + " (" + p.ChannelName + ")"
			}
			return p.Model
		},
		Audit: func(e multiagent.PublishAuditEvent) {
			if auditSvc == nil {
				return
			}
			detail := map[string]interface{}{"participantId": e.ParticipantID, "conversationId": e.ConversationID}
			for k, v := range e.Detail {
				detail[k] = v
			}
			auditSvc.RecordSystem(audit.Entry{Category: "workspace", Action: e.Action, Result: e.Result, Actor: "agent:" + e.ParticipantID,
				ResourceType: "conversation", ResourceID: e.ConversationID, Message: e.Message, Detail: detail})
		},
	}
	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		str := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
		conv := strings.TrimSpace(mcp.MCPConversationIDFromContext(ctx))
		pid := strings.TrimSpace(mcp.MCPParticipantIDFromContext(ctx))
		if conv == "" || pid == "" {
			return result(map[string]string{"error": "publish_file is only available inside an AI participant's private workspace; this run has none"}, true), nil
		}
		projectID := strings.TrimSpace(mcp.MCPProjectIDFromContext(ctx))
		if projectID == "" && db != nil {
			projectID, _ = db.GetConversationProjectID(conv)
		}
		if cfg != nil {
			pub.WorkspaceBase = cfg.Agent.WorkspaceRootDir
		}
		req := multiagent.PublishRequest{ConversationID: conv, ProjectID: projectID, ParticipantID: pid, Path: str("path"), Name: str("name")}
		switch strings.ToLower(str("action")) {
		case "", "publish":
			if req.Path == "" {
				return result(map[string]string{"error": "path is required"}, true), nil
			}
			f, err := pub.Publish(req)
			if err != nil {
				return result(map[string]string{"error": err.Error()}, true), nil
			}
			return result(map[string]interface{}{"published": f, "sharedPath": "shared/" + f.Name}, false), nil
		case "list":
			files, err := pub.List(req)
			if err != nil {
				return result(map[string]string{"error": err.Error()}, true), nil
			}
			return result(map[string]interface{}{"files": files}, false), nil
		default:
			return result(map[string]string{"error": "action must be publish or list"}, true), nil
		}
	})
}
