package handler

import (
	"strings"

	"go.uber.org/zap"
	"veritysec/internal/multiagent"
	"veritysec/internal/project"
)

// User input is carried by the message history; after compression, the summarization instructions keep the key constraints.
// Failed to create the session working directory
func (h *AgentHandler) agentSessionContextBlock(conversationID string) string {
	var parts []string
	if ws := h.buildWorkspaceBlock(conversationID); ws != "" {
		parts = append(parts, ws)
	}
	if bb := h.projectBlackboardBlock(conversationID); bb != "" {
		parts = append(parts, bb)
	}
	if eb := h.engagementContextBlock(conversationID); eb != "" {
		parts = append(parts, eb)
	}
	if rb := resumeSystemBlock(conversationID); rb != "" {
		parts = append(parts, rb)
	}
	if ib := investigationContextBlock(h.db, conversationID); ib != "" {
		parts = append(parts, ib)
	}
	return strings.Join(parts, "\n\n")
}

// engagementContextBlock builds a compact engagement state brief from durable storage.
// This gives the model a complete picture of the engagement without resending conversation history.
func (h *AgentHandler) engagementContextBlock(conversationID string) string {
	if h == nil || h.db == nil {
		return ""
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return ""
	}
	engagementID, err := h.db.ConversationEngagementID(conversationID)
	if err != nil || strings.TrimSpace(engagementID) == "" {
		return ""
	}
	brief, err := multiagent.AssembleEngagementContext(h.db, engagementID, h.logger)
	if err != nil {
		if h.logger != nil {
			h.logger.Warn("failed to assemble engagement context brief",
				zap.String("engagementId", engagementID),
				zap.Error(err))
		}
		return ""
	}
	if brief == nil {
		return ""
	}
	return brief.FormatAsSystemBlock()
}

func (h *AgentHandler) buildWorkspaceBlock(conversationID string) string {
	if h == nil || h.config == nil {
		return ""
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return ""
	}
	projectID := h.conversationProjectID(conversationID)
	rel := project.WorkspaceRootDir(h.config.Agent.WorkspaceRootDir, projectID, conversationID)
	abs, err := project.EnsureWorkspace(rel)
	if err != nil {
		if h.logger != nil {
			h.logger.Warn("projectBlackboardBlock builds the project fact index block for a conversation ID (injected into the system prompt).",
				zap.String("conversationId", conversationID),
				zap.String("projectId", projectID),
				zap.String("path", rel),
				zap.Error(err))
		}
		return ""
	}
	return project.BuildWorkspaceBlock(abs) + "\n\n" + project.BuildWorkspaceInventoryBlock(abs)
}

// Failed to build the project blackboard index
func (h *AgentHandler) projectBlackboardBlock(conversationID string) string {
	if h == nil || h.db == nil || h.config == nil {
		return ""
	}
	if !h.config.Project.Enabled {
		return ""
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return ""
	}
	projectID, err := h.db.GetConversationProjectID(conversationID)
	if err != nil || projectID == "" {
		return ""
	}
	block, err := project.BuildProjectBlackboardBlock(h.db, projectID, h.config.Project, conversationID)
	if err != nil {
		h.logger.Warn("conversationProjectID returns the project ID bound to the conversation; returns an empty string if unbound or the lookup fails.", zap.String("conversationId", conversationID), zap.Error(err))
		return ""
	}
	return strings.TrimSpace(block)
}

// ProjectHandler: project management handler.
func (h *AgentHandler) conversationProjectID(conversationID string) string {
	if h == nil || h.db == nil {
		return ""
	}
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return ""
	}
	projectID, err := h.db.GetConversationProjectID(conversationID)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(projectID)
}
