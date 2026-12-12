package handler

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"veritysec/internal/agentfinalizer"
	"veritysec/internal/database"
	"veritysec/internal/llm"
	"veritysec/internal/modelready"
	"veritysec/internal/multiagent"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// respondTypedTurnError answers a request that failed in prepare with {"error","code"} JSON and the typed status.
// It returns false when err is not a typed turn error, or when it is the legacy "task already running" case of a
// plain send on an SSE endpoint (which keeps reporting through an SSE error event).
func respondTypedTurnError(c *gin.Context, err error, req *ChatRequest) bool {
	var te *TurnError
	if !errors.As(err, &te) {
		return false
	}
	if te.Code == CodeConversationBusy && (req == nil || strings.TrimSpace(req.RetryOfMessageID) == "") {
		return false
	}
	c.Writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	c.Writer.Header().Del("Connection")
	c.JSON(te.Status, turnErrorBody(err, te.Message))
	return true
}

// recordCompletionOutcome stores how an assistant message ended (completion status, refusal) and, when a retry
// completed, marks the replaced message superseded and excluded from the model context.
func (h *AgentHandler) recordCompletionOutcome(messageID string, d agentfinalizer.Decision) {
	if h == nil || h.db == nil || messageID == "" {
		return
	}
	var refusal *database.MessageRefusal
	if d.Refusal != nil {
		cat, expl := "", ""
		if d.Refusal.Category != nil {
			cat = *d.Refusal.Category
		}
		if d.Refusal.Explanation != nil {
			expl = *d.Refusal.Explanation
		}
		refusal = database.NewMessageRefusal(cat, expl)
	}
	status := d.CompletionStatus()
	if err := h.db.SetMessageOutcome(messageID, status, refusal, false); err != nil && h.logger != nil {
		h.logger.Warn("failed to record message outcome", zap.String("messageId", messageID), zap.Error(err))
	}
	if status == agentfinalizer.CompletionCompleted {
		h.supersedeRetriedMessage(messageID)
	}
}

// recordFailedOutcome marks an assistant message as failed (or cancelled) without a finalization decision.
func (h *AgentHandler) recordFailedOutcome(messageID, status string) {
	if h == nil || h.db == nil || messageID == "" {
		return
	}
	if err := h.db.SetMessageOutcome(messageID, status, nil, false); err != nil && h.logger != nil {
		h.logger.Warn("failed to record message outcome", zap.String("messageId", messageID), zap.Error(err))
	}
}

// supersedeRetriedMessage links the replaced assistant message to its successful retry and keeps it out of the
// model context. It runs only after the retry completed, so a failed retry never hides the earlier answer.
func (h *AgentHandler) supersedeRetriedMessage(newMessageID string) {
	var retryOf sql.NullString
	if err := h.db.QueryRow(`SELECT retry_of_message_id FROM messages WHERE id = ?`, newMessageID).Scan(&retryOf); err != nil || !retryOf.Valid || retryOf.String == "" {
		return
	}
	if err := h.db.MarkSuperseded(retryOf.String, newMessageID); err != nil && h.logger != nil {
		h.logger.Warn("failed to mark message superseded", zap.String("messageId", retryOf.String), zap.Error(err))
	}
}

// syncServedAuthor re-binds the assistant message to the channel/model that actually served its last model call
// (a same-run failover can differ from the requested channel).
func (h *AgentHandler) syncServedAuthor(prep *multiAgentPrepared, attr *multiagent.RunAttribution) {
	if h == nil || prep == nil || prep.AssistantMessageID == "" || attr == nil || prep.Channel == nil {
		return
	}
	info, ok := attr.Served()
	if !ok || (info.ChannelID == prep.Channel.ID && strings.EqualFold(info.Model, prep.Channel.Model)) {
		return
	}
	in := participantInputFor(prep, info.ChannelID, info.Provider, info.Model, h.channelDisplayName(info.ChannelID))
	if _, err := h.db.AssignAssistantAuthor(prep.AssistantMessageID, prep.ConversationID, in); err != nil && h.logger != nil {
		h.logger.Warn("failed to record the failover author", zap.String("messageId", prep.AssistantMessageID), zap.Error(err))
	}
}

func (h *AgentHandler) channelDisplayName(channelID string) string {
	if h.config != nil {
		if ch, ok := h.config.AI.Channels[channelID]; ok && strings.TrimSpace(ch.Name) != "" {
			return strings.TrimSpace(ch.Name)
		}
	}
	return channelID
}

// failurePayload classifies a run failure for the client: completionStatus "failed" plus the provider-error class
// (402 quota/billing, 401/403 auth, 429 rate limit, network, ...) from modelready.Classify. errorKind (set by the
// runner) is kept as is.
func failurePayload(err error) map[string]interface{} {
	out := map[string]interface{}{"completionStatus": agentfinalizer.CompletionFailed}
	if err == nil {
		return out
	}
	cls := modelready.Classify(err)
	failure := map[string]interface{}{"status": string(cls.Status), "reason": string(cls.Reason)}
	if cls.HTTPStatus > 0 {
		failure["httpStatus"] = cls.HTTPStatus
	}
	out["failure"] = failure
	return out
}

// authorPayload is the author object (or nil) of an assistant message for SSE/JSON payloads.
func (h *AgentHandler) authorPayload(messageID string) interface{} {
	if a := h.authorForMessage(messageID); a != nil {
		return a
	}
	return nil
}

// refusalDecision builds the terminal decision of a turn the provider refused.
func (h *AgentHandler) refusalDecision(conversationID, assistantMessageID, agentMode string, ref *llm.RefusalError, mcpIDs []string) agentfinalizer.Decision {
	return agentfinalizer.Decide(h.db, agentfinalizer.Input{
		Response:           llm.RefusalUserMessage(ref),
		ConversationID:     conversationID,
		AssistantMessageID: assistantMessageID,
		AgentMode:          agentMode,
		MCPExecutionIDs:    mcpIDs,
		Refusal:            agentfinalizer.NewRefusal(ref.Category, ref.Explanation),
	})
}

// failPlaceholder replaces the "Processing..." text of a turn that failed before the agent started.
func (h *AgentHandler) failPlaceholder(conversationID, assistantMessageID, text string) {
	if h == nil || h.db == nil || assistantMessageID == "" {
		return
	}
	_, _ = h.db.Exec("UPDATE messages SET content = ?, updated_at = ? WHERE id = ?", text, time.Now(), assistantMessageID)
	_ = h.db.AddProcessDetail(assistantMessageID, conversationID, "error", text, nil)
	h.recordFailedOutcome(assistantMessageID, agentfinalizer.CompletionFailed)
}

func participantInputFor(prep *multiAgentPrepared, channelID, provider, model, channelName string) database.ParticipantInput {
	return database.ParticipantInput{ChannelID: channelID, ChannelName: channelName, Provider: provider, Model: model, RoleName: prep.RoleName}
}
