package handler

import (
	"go.uber.org/zap"
)

// releaseWorkItemsOnRunEnd auto-releases work items this conversation holds
// when a run terminates. When runID is provided, only items claimed by that
// specific run are released — this prevents one run from releasing another
// run's claims in the same conversation.
func (h *AgentHandler) releaseWorkItemsOnRunEnd(conversationID, runID, runStatus string, executionIDs []string) {
	if h == nil || h.db == nil {
		return
	}
	released, err := h.db.ReleaseConversationWorkItems(conversationID, runID, runStatus, executionIDs)
	if err != nil && h.logger != nil {
		h.logger.Warn("work lifecycle: failed to release items on run end",
			zap.String("conversationId", conversationID),
			zap.String("runId", runID),
			zap.String("runStatus", runStatus),
			zap.Error(err))
		return
	}
	if released > 0 && h.logger != nil {
		h.logger.Info("work lifecycle: auto-released items on run end",
			zap.String("conversationId", conversationID),
			zap.String("runId", runID),
			zap.String("runStatus", runStatus),
			zap.Int("released", released))
	}
}
