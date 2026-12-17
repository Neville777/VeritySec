package handler

import (
	"fmt"
	"net/http"
	"strings"

	"veritysec/internal/agent"
	"veritysec/internal/audit"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/escalation"
	"veritysec/internal/mcp/builtin"
	"veritysec/internal/multiagent"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// multiAgentPrepared is the session and message preparation result of a multi-agent request before calling Eino.
type multiAgentPrepared struct {
	ConversationID string
	CreatedNew     bool
	History        []agent.ChatMessage
	FinalMessage   string
	RoleTools      []string
	RoleProfile    multiagent.RoleProfile
	// RoleName / Phase are the conversation's EFFECTIVE role and phase for this turn (persisted values for an
	// existing conversation). Phase "light" means the turn runs with the light role and only start_investigation.
	RoleName           string
	Phase              string
	AssistantMessageID string
	UserMessageID      string
	OwnerUserID        string
	// Channel is the AI channel that serves this turn (resolved before any write); RetryOfMessageID is set when the
	// turn redoes an earlier assistant message on that channel.
	Channel          *turnChannel
	RetryOfMessageID string
	// ParticipantID is the AI participant (conversation_participants.id) that serves this turn. It scopes every file
	// path of the run (private workspace, spill, sandbox). Empty for light-phase turns, roles without framework tools
	// and runs where no participant could be resolved: those keep the shared legacy layout.
	ParticipantID string
	// ActingParticipantID is the participant serving this turn regardless of role or phase (delegation uses it).
	ActingParticipantID string
}

func chatRequestAgentMode(req *ChatRequest, source string) string {
	if strings.HasPrefix(strings.TrimSpace(source), "multi_agent") {
		return config.NormalizeMultiAgentOrchestration(req.Orchestration)
	}
	return "eino_single"
}

// lightPhaseSource reports whether a request source can run light-phase turns. Only the interactive single-agent
// chat endpoints implement the light turn and its escalation re-run; batch queues, robots, workflows, multi-agent
// orchestration, async/continue/resume runs always start (and run) as investigations.
func lightPhaseSource(source string) bool {
	return source == "eino_agent" || source == "eino_agent_stream"
}

func (h *AgentHandler) roleUsable(name string) bool {
	if h.config == nil || h.config.Roles == nil {
		return false
	}
	r, ok := h.config.Roles[name]
	return ok && r.Enabled
}

// initialRoleAndPhase decides the role and phase of a NEW conversation. It is evaluated once, at creation, and the
// result is persisted; it is never recomputed for an existing conversation.
//
//   - A request with an EXPLICIT role (UI role selector: not empty, not "default") means the user chose an agent, so
//     that role is honoured and the conversation starts in the investigation phase. The one exception is an explicit
//     role equal to the channel's own default_role (the selector remembering the light role), which stays light.
//   - Otherwise the channel's default_role (config ai.channels.<id>.default_role) starts the conversation in the
//     light phase, provided that role exists and is enabled and the request source supports light turns.
//   - A channel without default_role, a missing/disabled role, WebShell conversations and other sources behave exactly
//     as before: role = request role, phase = investigation.
func (h *AgentHandler) initialRoleAndPhase(req *ChatRequest, source string, webshell bool) (role, phase string) {
	role, phase = req.Role, database.AgentPhaseInvestigation
	if h.config == nil || webshell || !lightPhaseSource(source) {
		return
	}
	chRole, chPhase := escalation.InitialPhase(h.config.AI, req.AIChannelID)
	if chRole == "" {
		return
	}
	explicit := strings.TrimSpace(req.Role) != "" && !strings.EqualFold(strings.TrimSpace(req.Role), "default")
	if explicit && strings.TrimSpace(req.Role) != chRole {
		return
	}
	if !h.roleUsable(chRole) {
		h.logger.Warn("channel default_role is missing or disabled; starting the conversation as an investigation",
			zap.String("channel", req.AIChannelID), zap.String("role", chRole))
		return
	}
	return chRole, chPhase
}

// existingRoleAndPhase returns the role and phase an EXISTING conversation runs with. A light conversation always
// uses its persisted role (the request role is ignored). An investigation conversation uses the request role, except
// that an empty/"default" request role never replaces a persisted channel-managed role (see IsChannelManagedRole).
func (h *AgentHandler) existingRoleAndPhase(reqRole string, conv *database.Conversation) (role, phase string) {
	phase = database.NormalizeAgentPhase(conv.AgentPhase)
	if phase == database.AgentPhaseLight {
		return conv.RoleName, phase
	}
	r := strings.TrimSpace(reqRole)
	if (r == "" || strings.EqualFold(r, "default")) && h.config != nil && h.config.AI.IsChannelManagedRole(conv.RoleName) {
		return conv.RoleName, phase
	}
	return reqRole, phase
}

func (h *AgentHandler) prepareMultiAgentSession(req *ChatRequest, c *gin.Context, source string) (*multiAgentPrepared, error) {
	if len(req.Attachments) > maxAttachments {
		return nil, fmt.Errorf("at most %d attachments allowed", maxAttachments)
	}

	conversationID := strings.TrimSpace(req.ConversationID)
	projectID := strings.TrimSpace(effectiveProjectID(h.config, req.ProjectID))
	webshellID := strings.TrimSpace(req.WebShellConnectionID)
	session, hasSession := security.CurrentSession(c)
	if !hasSession || !session.Permissions["chat:write"] {
		return nil, fmt.Errorf("no permission to write to the conversation")
	}
	canAccess := func(resourceType, resourceID string) bool {
		if !hasSession || h.db == nil || strings.TrimSpace(resourceID) == "" {
			return false
		}
		return h.db.UserCanAccessResource(session.UserID, session.Scope, resourceType, resourceID)
	}
	if projectID != "" && (!session.Permissions["project:read"] || !canAccess("project", projectID)) {
		return nil, fmt.Errorf("no permission to access the target project")
	}
	if webshellID != "" && (!session.Permissions["webshell:write"] || !canAccess("webshell", webshellID)) {
		return nil, fmt.Errorf("no permission to access this WebShell connection")
	}
	// Everything that can reject the request is decided here, BEFORE any database write: the serving channel
	// (an unknown non-empty id is an error, never a silent fall-back to the default channel), the retry target and
	// the permission/readiness of an explicitly chosen channel.
	if strings.TrimSpace(req.RetryOfMessageID) != "" && !strings.HasPrefix(source, "eino_agent") {
		return nil, newTurnError(http.StatusBadRequest, CodeRetryNotSupported, "retry on another model is only supported by the single-agent endpoints")
	}
	catalog := h.channelCatalogOrDefault()
	turnChan, terr := catalog.Lookup(req.AIChannelID)
	if terr != nil {
		// Only an explicitly named channel that does not exist is rejected here. When the DEFAULT channel cannot be
		// resolved (or the configuration is not loaded) the run itself reports it, exactly as before.
		if strings.TrimSpace(req.AIChannelID) != "" && h.config != nil {
			return nil, terr
		}
		if strings.TrimSpace(req.RetryOfMessageID) != "" {
			return nil, terr
		}
		turnChan = &turnChannel{}
	}
	var retry *retryTarget
	if strings.TrimSpace(req.RetryOfMessageID) != "" {
		if strings.TrimSpace(req.AIChannelID) == "" {
			return nil, newTurnError(http.StatusBadRequest, CodeUnknownAIChannel, "aiChannelId is required to retry a message on another model")
		}
		if retry, terr = h.validateRetryTarget(req, source, session); terr != nil {
			return nil, terr
		}
		if h.tasks != nil && h.tasks.GetTask(conversationID) != nil {
			return nil, &TurnError{Status: http.StatusConflict, Code: CodeConversationBusy, Message: ErrTaskAlreadyRunning.Error(), cause: ErrTaskAlreadyRunning}
		}
	}
	if retry != nil || (strings.HasSuffix(source, "_continue") && turnChan.Explicit) {
		if terr := catalog.ValidateSwitch(c.Request.Context(), turnChan, session); terr != nil {
			return nil, terr
		}
	}
	createdNew := false
	effRole, phase := req.Role, database.AgentPhaseInvestigation
	if conversationID == "" {
		effRole, phase = h.initialRoleAndPhase(req, source, webshellID != "")
		title := safeTruncateString(req.Message, 50)
		var conv *database.Conversation
		var err error
		// No project chosen for a new chat: create one, named from the first message, and bind the chat to it.
		if projectID == "" && webshellID == "" && h.config != nil && h.config.Project.AutoCreateChatProjectsEnabled() &&
			session.Permissions["project:write"] && strings.TrimSpace(req.Message) != "" {
			if proj, perr := h.db.CreateProject(&database.Project{Name: h.autoNameProject(c.Request.Context(), req.Message, turnChan.ID), Status: "active"}); perr == nil {
				projectID = proj.ID
				_ = h.db.SetResourceOwner("project", proj.ID, session.UserID)
			}
		}
		meta := audit.ConversationCreateMetaFromGin(c, source)
		meta.ProjectID = projectID
		meta.RoleName = effRole
		meta.AgentPhase = phase
		meta.AgentMode = chatRequestAgentMode(req, source)
		if webshellID != "" {
			meta.Source = source + "_webshell"
			meta.WebShellConnectionID = webshellID
			conv, err = h.db.CreateConversationWithWebshell(meta.WebShellConnectionID, title, meta)
		} else {
			conv, err = h.db.CreateConversation(title, meta)
		}
		if err != nil {
			return nil, fmt.Errorf("failed to create conversation: %w", err)
		}
		conversationID = conv.ID
		createdNew = true
		if hasSession {
			_ = h.db.SetResourceOwner("conversation", conversationID, session.UserID)
			_ = h.db.AssignResourceToUser(session.UserID, "conversation", conversationID)
		}
	} else {
		existing, err := h.db.GetConversation(conversationID)
		if err != nil {
			return nil, fmt.Errorf("conversation not found")
		}
		if retry != nil {
			// A model switch never changes the conversation's persisted role.
			req.Role = existing.RoleName
		}
		effRole, phase = h.existingRoleAndPhase(req.Role, existing)
		if phase == database.AgentPhaseLight && !lightPhaseSource(source) {
			return nil, fmt.Errorf("this conversation is in the light phase; send a message in the chat or press Start investigation to continue")
		}
		if !canAccess("conversation", conversationID) {
			return nil, fmt.Errorf("no permission to access this conversation")
		}
	}
	if h.tasks != nil && h.tasks.GetTask(conversationID) != nil {
		return nil, &TurnError{Status: http.StatusConflict, Code: CodeConversationBusy, Message: ErrTaskAlreadyRunning.Error(), cause: ErrTaskAlreadyRunning}
	}
	req.Role = effRole
	if phase != database.AgentPhaseLight { // a light conversation's persisted role is never rewritten by a request
		if err := h.db.SetConversationRoleName(conversationID, effRole); err != nil {
			h.logger.Warn("failed to update conversation role", zap.String("conversationId", conversationID), zap.String("role", effRole), zap.Error(err))
		}
	}
	if err := h.db.SetConversationAgentMode(conversationID, chatRequestAgentMode(req, source)); err != nil {
		h.logger.Warn("failed to update conversation mode", zap.String("conversationId", conversationID), zap.String("source", source), zap.String("orchestration", req.Orchestration), zap.Error(err))
	}

	agentHistoryMessages, err := h.loadHistoryFromAgentTrace(conversationID)
	if err != nil {
		historyMessages, getErr := h.db.GetMessages(conversationID)
		if getErr != nil {
			agentHistoryMessages = []agent.ChatMessage{}
		} else {
			if retry != nil {
				for i := range historyMessages {
					if historyMessages[i].ID == retry.UserMessageID {
						historyMessages = historyMessages[:i]
						break
					}
				}
			}
			agentHistoryMessages = dbMessagesToAgentChatMessages(historyMessages)
		}
	}
	// The participant that wrote the previous assistant message; a different serving model takes over.
	curParticipant := database.ParticipantInput{ChannelID: turnChan.ID, ChannelName: turnChan.Name, Provider: turnChan.Provider, Model: turnChan.Model, RoleName: effRole}
	prevAuthor, _ := h.db.LastAssistantAuthor(conversationID, "")
	handover := prevAuthor != nil && turnChan.ID != "" && !sameParticipant(prevAuthor, curParticipant)
	agentHistoryMessages = h.prepareTurnHistory(agentHistoryMessages, turnChan, handover, retry)
	if retry != nil {
		// The retried turn reuses its existing user message: no second user row, no new attachments.
		req.Message = retry.UserContent
		req.Attachments = nil
	}

	resolvedMessage, resolveErr := h.db.ResolveConversationPlaceholders(conversationID, req.Message)
	if resolveErr != nil {
		return nil, fmt.Errorf("failed to resolve conversation placeholder: %w", resolveErr)
	}
	req.Message = resolvedMessage
	finalMessage := req.Message
	var roleTools []string
	var roleProfile multiagent.RoleProfile
	if webshellID != "" {
		conn, errConn := h.db.GetWebshellConnection(webshellID)
		if errConn != nil || conn == nil {
			h.logger.Warn("WebShell AI assistant: connection not found", zap.String("id", req.WebShellConnectionID), zap.Error(errConn))
			return nil, fmt.Errorf("WebShell connection not found")
		}
		webshellContext := BuildWebshellAssistantContext(conn, WebshellSkillHintMultiAgent, req.Message)
		// In WebShell mode, if a role is also specified, append the role user_prompt (the toolset is still limited to WebShell-specific tools)
		if req.Role != "" && req.Role != "default" && h.config != nil && h.config.Roles != nil {
			if role, exists := h.config.Roles[req.Role]; exists && role.Enabled && role.UserPrompt != "" {
				finalMessage = role.UserPrompt + "\n\n" + webshellContext
				h.logger.Info("WebShell + role: applying role prompt (multi-agent)", zap.String("role", req.Role))
			} else {
				finalMessage = webshellContext
			}
		} else {
			finalMessage = webshellContext
		}
		roleTools = []string{
			builtin.ToolWebshellExec,
			builtin.ToolWebshellFileList,
			builtin.ToolWebshellFileRead,
			builtin.ToolWebshellFileWrite,
			builtin.ToolRecordVulnerability,
			builtin.ToolListVulnerabilities,
			builtin.ToolGetVulnerability,
			builtin.ToolUpdateVulnerabilityStatus,
			builtin.ToolUpsertProjectFact,
			builtin.ToolGetProjectFact,
			builtin.ToolListProjectFacts,
			builtin.ToolSearchProjectFacts,
			builtin.ToolDeprecateProjectFact,
			builtin.ToolRestoreProjectFact,
			builtin.ToolListKnowledgeRiskTypes,
			builtin.ToolSearchKnowledgeBase,
		}
	} else if phase == database.AgentPhaseLight {
		// Light phase: the persisted role's system prompt only; NO role tools (the runner gives the model just
		// start_investigation) and no user_prompt prefix (it is applied from the investigation role after escalation).
		prompt := lightFallbackPrompt
		if h.config != nil && h.config.Roles != nil {
			if role, exists := h.config.Roles[req.Role]; exists && role.Enabled && strings.TrimSpace(role.SystemPrompt) != "" {
				prompt = role.SystemPrompt
			}
		}
		roleProfile = multiagent.RoleProfile{SystemPrompt: prompt, DisableFrameworkTools: true}
	} else if req.Role != "" && req.Role != "default" && h.config != nil && h.config.Roles != nil {
		if role, exists := h.config.Roles[req.Role]; exists && role.Enabled {
			if role.UserPrompt != "" {
				finalMessage = role.UserPrompt + "\n\n" + req.Message
			}
			roleTools = role.Tools
			roleProfile = multiagent.RoleProfile{SystemPrompt: role.SystemPrompt, DisableFrameworkTools: role.DisableFrameworkTools}
		}
	}

	retest, retestErr := h.db.GetVulnerabilityRetest(conversationID)
	if retestErr != nil {
		return nil, fmt.Errorf("failed to read retest context: %w", retestErr)
	}
	if retest != nil && len(roleTools) > 0 {
		// Retesting requires these tools even when the inherited role has an
		// older tool allowlist. MCP still enforces user and finding permissions.
		roleTools = append(append([]string(nil), roleTools...), builtin.ToolGetVulnerability, builtin.ToolUpdateVulnerabilityStatus)
	}

	finalMessage, resolveErr = h.db.ResolveConversationPlaceholders(conversationID, finalMessage)
	if resolveErr != nil {
		return nil, fmt.Errorf("failed to resolve prompt placeholder: %w", resolveErr)
	}

	var savedPaths []string
	if len(req.Attachments) > 0 {
		var aerr error
		savedPaths, aerr = saveAttachmentsToDateAndConversationDir(req.Attachments, conversationID, h.logger)
		if aerr != nil {
			return nil, fmt.Errorf("failed to save uploaded file: %w", aerr)
		}
	}
	finalMessage = appendAttachmentsToMessage(finalMessage, req.Attachments, savedPaths)

	userMessageID := ""
	if retry != nil {
		userMessageID = retry.UserMessageID
	} else {
		userContent := userMessageContentForStorage(req.Message, req.Attachments, savedPaths)
		userMsgRow, uerr := h.db.AddMessage(conversationID, "user", userContent, nil)
		if uerr != nil {
			h.logger.Error("failed to save user message", zap.Error(uerr))
			return nil, fmt.Errorf("failed to save user message: %w", uerr)
		}
		if retest != nil {
			if err := h.db.SetVulnerabilityRetestPrompt(conversationID, ""); err != nil {
				h.logger.Warn("failed to clear sent retest prompt", zap.Error(err))
			}
		}
		if userMsgRow != nil {
			userMessageID = userMsgRow.ID
		}
	}

	assistantMsg, aerr := h.db.AddMessage(conversationID, "assistant", "Processing...", nil)
	var assistantMessageID string
	var participantID string
	var actingParticipantID string
	if aerr != nil {
		h.logger.Warn("failed to create assistant message placeholder", zap.Error(aerr))
	} else if assistantMsg != nil {
		assistantMessageID = assistantMsg.ID
		// Who writes this message: the participant of the resolved serving channel.
		if turnChan.ID != "" || turnChan.Model != "" {
			if part, perr := h.db.AssignAssistantAuthor(assistantMessageID, conversationID, curParticipant); perr != nil {
				h.logger.Warn("failed to record assistant message author", zap.String("messageId", assistantMessageID), zap.Error(perr))
			} else if part != nil {
				actingParticipantID = part.ID
				if phase != database.AgentPhaseLight && !roleProfile.DisableFrameworkTools {
					participantID = part.ID
				}
			}
		}
		if retry != nil {
			if rerr := h.db.SetMessageRetryOf(assistantMessageID, retry.AssistantMessageID); rerr != nil {
				h.logger.Warn("failed to record retry link", zap.String("messageId", assistantMessageID), zap.Error(rerr))
			}
		}
	}
	// The handover brief is delivered once, to the first run that builds a session context block after the serving
	// model changed. A light-phase run builds none (the light prompt stays tiny), so the brief reaches the model only
	// if the turn escalates to an investigation; an undelivered brief is replaced on the next turn.
	handoverBriefs.Delete(conversationID)
	if handover {
		if brief := h.buildHandoverBrief(conversationID, prevAuthor, curParticipant); brief != "" {
			handoverBriefs.Store(conversationID, brief)
		}
	}

	return &multiAgentPrepared{
		ConversationID:      conversationID,
		CreatedNew:          createdNew,
		History:             agentHistoryMessages,
		FinalMessage:        finalMessage,
		RoleTools:           roleTools,
		RoleProfile:         roleProfile,
		RoleName:            req.Role,
		Phase:               phase,
		AssistantMessageID:  assistantMessageID,
		UserMessageID:       userMessageID,
		OwnerUserID:         session.UserID,
		Channel:             turnChan,
		RetryOfMessageID:    retryOfID(retry),
		ParticipantID:       participantID,
		ActingParticipantID: actingParticipantID,
	}, nil
}

func retryOfID(r *retryTarget) string {
	if r == nil {
		return ""
	}
	return r.AssistantMessageID
}
