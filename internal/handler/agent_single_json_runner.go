package handler

import (
	"context"
	"errors"
	"github.com/gin-gonic/gin"
	"net/http"
	"strings"
	"veritysec/internal/agentfinalizer"
	"veritysec/internal/delegation"
	"veritysec/internal/multiagent"
)

func (h *AgentHandler) runSingleJSON(taskCtx, baseCtx context.Context, cancelWithCause context.CancelCauseFunc, req *ChatRequest, prep *multiAgentPrepared, status *string, respond func(int, interface{})) {
	progressCallback := h.createProgressCallback(taskCtx, cancelWithCause, prep.ConversationID, prep.AssistantMessageID, nil)
	taskCtx = multiagent.WithHITLToolInterceptor(taskCtx, func(ctx context.Context, toolName, arguments string) (string, error) {
		return h.interceptHITLForEinoTool(ctx, cancelWithCause, prep.ConversationID, prep.AssistantMessageID, nil, toolName, arguments)
	})

	if h.config == nil {
		h.failPlaceholder(prep.ConversationID, prep.AssistantMessageID, "server configuration not loaded")
		respond(http.StatusInternalServerError, gin.H{"error": "server configuration not loaded"})
		return
	}
	runCfg, _, err := h.configForAIChannel(req.AIChannelID)
	if err != nil {
		h.failPlaceholder(prep.ConversationID, prep.AssistantMessageID, err.Error())
		respond(http.StatusBadRequest, turnErrorBody(err, err.Error()))
		return
	}
	h.applyBYOKOverrideForUser(runCfg, prep.OwnerUserID)

	turnRole := newSingleTurnRole(prep, strings.TrimSpace(req.AIChannelID))
	curHist := prep.History
	curMsg := prep.FinalMessage
	var result *multiagent.RunResult
	var runErr error
	var emptyResponseContinueAttempt int
	var finalizationAutoContinueAttempt int
	var engagementStageNudgeAttempt int
	var announcedWorkNudgeAttempt int
	var decision agentfinalizer.Decision
	var autoCancelledPendingExecutionIDs []string
	// Attributes every model call to this assistant message and records the model that actually served it.
	attr := &multiagent.RunAttribution{MessageID: prep.AssistantMessageID}
	taskCtx = multiagent.WithRunAttribution(taskCtx, attr)
	taskCtx = delegation.WithTurn(taskCtx, h.delegationTurn(prep.ConversationID, prep.AssistantMessageID, nil))
	for {
		result, runErr = h.runEinoSingleTurn(
			taskCtx,
			runCfg,
			turnRole,
			prep.ConversationID,
			curMsg,
			curHist,
			progressCallback,
			chatReasoningToClientIntent(req.Reasoning),
		)
		if runErr != nil {
			h.markEngagementStageOnRunEnd(prep.ConversationID, prep.AssistantMessageID, "", runErr)
			// A typed provider refusal is a terminal outcome of the turn, recorded with its reason; the user decides
			// whether another model takes over. It is never retried or routed around.
			if ref, refused := multiagent.ProviderRefusal(runErr); refused && !errors.Is(context.Cause(baseCtx), ErrTaskCancelled) {
				if result == nil {
					result = &multiagent.RunResult{}
				}
				result.Response, result.LastAgentTraceOutput = "", ""
				decision = h.refusalDecision(prep.ConversationID, prep.AssistantMessageID, "eino_single", ref, result.MCPExecutionIDs)
				break
			}
			if shouldPersistEinoAgentTraceAfterRunError(baseCtx) {
				h.persistEinoAgentTraceForResume(prep.ConversationID, result)
			}
			h.failPlaceholder(prep.ConversationID, prep.AssistantMessageID, "Execution failed: "+multiagent.EinoClientRunErrorMessage(runErr))
			body := gin.H{"error": runErr.Error(), "author": h.authorPayload(prep.AssistantMessageID), "assistantMessageId": prep.AssistantMessageID}
			for k, v := range failurePayload(runErr) {
				body[k] = v
			}
			respond(http.StatusInternalServerError, body)
			return
		}
		mw := &h.config.MultiAgent.EinoMiddleware
		if h.tryContinueOnEinoEmptyResponse(taskCtx, mw, prep.ConversationID, result, &emptyResponseContinueAttempt, &curHist, &curMsg, progressCallback) {
			continue
		}
		decision = h.decideAgentRunForDeliveryWithPolicy(prep.ConversationID, prep.AssistantMessageID, "eino_single", result, result.MCPExecutionIDs, requestRequiresExecutionEvidence(req))
		if cancelled := h.cleanupPendingToolExecutionsAfterIteration(taskCtx, prep.ConversationID, decision, progressCallback); len(cancelled) > 0 {
			autoCancelledPendingExecutionIDs = mergeMCPExecutionIDLists(autoCancelledPendingExecutionIDs, cancelled)
			decision = h.decideAgentRunForDeliveryWithPolicy(prep.ConversationID, prep.AssistantMessageID, "eino_single", result, result.MCPExecutionIDs, requestRequiresExecutionEvidence(req))
		}
		if h.tryAutoContinueAfterFinalization(taskCtx, prep.ConversationID, result, decision, &finalizationAutoContinueAttempt, &curHist, &curMsg, progressCallback) {
			continue
		}
		if h.tryAutoContinueForAnnouncedWork(taskCtx, prep.ConversationID, result, decision, &announcedWorkNudgeAttempt, &curHist, &curMsg, progressCallback) {
			continue
		}
		if h.tryAutoContinueForEngagementStage(taskCtx, mw, prep.ConversationID, result, decision, &engagementStageNudgeAttempt, &curHist, &curMsg, progressCallback) {
			continue
		}
		break
	}

	h.syncServedAuthor(prep, attr)
	h.persistFinalizationDecision(prep.ConversationID, prep.AssistantMessageID, "eino_single", result.MCPExecutionIDs, multiagent.AggregatedReasoningFromTraceJSON(result.LastAgentTraceInput), decision)
	if result.LastAgentTraceInput != "" || result.LastAgentTraceOutput != "" {
		_ = h.db.SaveAgentTrace(prep.ConversationID, result.LastAgentTraceInput, result.LastAgentTraceOutput)
	}

	responseText := decision.FinalText
	if !decision.Finalizable {
		responseText = finalizationBlockedMessage(decision)
	}

	*status = decision.Status
	if *status == "" {
		*status = "completed"
	}
	body := gin.H{
		"author":                           h.authorPayload(prep.AssistantMessageID),
		"completionStatus":                 decision.CompletionStatus(),
		"response":                         responseText,
		"conversationId":                   prep.ConversationID,
		"mcpExecutionIds":                  result.MCPExecutionIDs,
		"assistantMessageId":               prep.AssistantMessageID,
		"agentMode":                        "eino_single",
		"finalized":                        decision.Finalized,
		"finalizable":                      decision.Finalizable,
		"status":                           decision.Status,
		"completionReason":                 decision.CompletionReason,
		"evidenceVerified":                 decision.EvidenceVerified,
		"evidenceRefs":                     decision.EvidenceRefs,
		"pendingExecutionIds":              decision.PendingExecutionIDs,
		"missingChecks":                    decision.MissingChecks,
		"autoCancelledPendingExecutionIds": autoCancelledPendingExecutionIDs,
	}
	if decision.Refusal != nil {
		body["refusal"] = decision.Refusal
	}
	if prep.RetryOfMessageID != "" {
		body["retryOfMessageId"] = prep.RetryOfMessageID
	}
	respond(http.StatusOK, body)
}
