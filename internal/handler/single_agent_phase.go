package handler

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"veritysec/internal/agent"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/escalation"
	"veritysec/internal/mcp"
	"veritysec/internal/multiagent"
	"veritysec/internal/reasoning"

	"go.uber.org/zap"
)

// lightFallbackPrompt is used for a light-phase turn when the persisted light role is missing, disabled or has no
// system_prompt (for example the role file was deleted after the conversation was created). It must stay tiny.
const lightFallbackPrompt = "You are the VeritySec assistant. Answer general questions and greet the user. " +
	"In this mode you cannot run security tools. When the user asks for security testing, reconnaissance, scanning, or to " +
	"start or continue an investigation, call start_investigation with the reason and a one-line target summary, then " +
	"follow the tool result. If the tool refuses, tell the user the refusal reason plainly. Never claim authorization or scope."

// SetEscalator wires the server-side escalation decision maker used by light-phase turns (start_investigation tool).
func (h *AgentHandler) SetEscalator(e *escalation.Escalator) { h.escalator = e }

// singleTurnRole is the role/phase state of one user message on the single-agent endpoints. Escalated is set once the
// light turn has been re-run as an investigation; it caps the re-run at ONE per user message.
type singleTurnRole struct {
	Name      string
	Phase     string
	Tools     []string
	Profile   multiagent.RoleProfile
	Channel   string
	Escalated bool
	// Prep is the prepared turn. On escalation its RoleName/Phase/ParticipantID are updated so that the author
	// role, later auto-continue runs and the participant file workspace all follow the role that really answers.
	Prep *multiAgentPrepared
}

func newSingleTurnRole(prep *multiAgentPrepared, channel string) *singleTurnRole {
	return &singleTurnRole{Name: prep.RoleName, Phase: prep.Phase, Tools: prep.RoleTools, Profile: prep.RoleProfile, Channel: channel, Prep: prep}
}

// runEinoSingleTurn runs one single-agent model run for the conversation's current phase.
//
// Light phase: the run gets the light role's system prompt and ONLY start_investigation. If the server escalates the
// conversation during the run, the aborted light run is discarded (multiagent.ErrEscalated: no result, no saved agent
// trace, so the model-facing history for the investigation run contains only the history before this user message and
// the user message itself; the light run's tool call stays visible in the assistant message's process details and in the
// audit log), the persisted role/phase are reloaded, the UI is told via a progress event, and the SAME user message is
// re-run once with the investigation role's prompt and full tool set. A refusal is a normal tool result: the model
// relays it and nothing is re-run.
func (h *AgentHandler) runEinoSingleTurn(
	ctx context.Context,
	runCfg *config.Config,
	st *singleTurnRole,
	conversationID, message string,
	history []agent.ChatMessage,
	progress func(eventType, msg string, data interface{}),
	reasoningClient *reasoning.ClientIntent,
) (*multiagent.RunResult, error) {
	run := func() (*multiagent.RunResult, error) {
		rctx := ctx
		sessionBlock := ""
		if st.Phase == database.AgentPhaseLight {
			// No project/environment/session context blocks in the light prompt: "hello" must stay tiny.
			rctx = multiagent.WithLightTurn(rctx, multiagent.LightTurn{Escalator: h.escalator, Channel: st.Channel})
		} else {
			sessionBlock = h.agentSessionContextBlockCtx(ctx, conversationID)
		}
		rctx = multiagent.WithRoleProfile(rctx, st.Profile)
		if st.Escalated && st.Prep != nil {
			// The re-run is a different phase/role: it gets its own participant workspace id (or none).
			rctx = mcp.WithMCPParticipantID(rctx, st.Prep.ParticipantID)
			rctx = mcp.WithMCPActingParticipantID(rctx, st.Prep.ActingParticipantID)
		}
		return multiagent.RunEinoSingleChatModelAgent(rctx, runCfg, &runCfg.MultiAgent, h.agent, h.db, h.logger,
			conversationID, h.conversationProjectID(conversationID), message, history, st.Tools, progress, reasoningClient, sessionBlock)
	}
	res, err := run()
	if !errors.Is(err, multiagent.ErrEscalated) {
		return res, err
	}
	if st.Escalated {
		return nil, fmt.Errorf("escalation re-run limit reached")
	}
	st.Escalated = true
	conv, gerr := h.db.GetConversation(conversationID)
	if gerr != nil {
		return nil, gerr
	}
	if database.NormalizeAgentPhase(conv.AgentPhase) != database.AgentPhaseInvestigation {
		return nil, fmt.Errorf("conversation was not promoted to investigation")
	}
	st.Name, st.Phase = conv.RoleName, database.AgentPhaseInvestigation
	st.Tools, st.Profile = nil, multiagent.RoleProfile{}
	if r := strings.TrimSpace(conv.RoleName); r != "" && !strings.EqualFold(r, "default") && h.config != nil && h.config.Roles != nil {
		if role, ok := h.config.Roles[r]; ok && role.Enabled {
			st.Tools = role.Tools
			st.Profile = multiagent.RoleProfile{SystemPrompt: role.SystemPrompt, DisableFrameworkTools: role.DisableFrameworkTools}
			if role.UserPrompt != "" {
				message = role.UserPrompt + "\n\n" + message
				if resolved, rerr := h.db.ResolveConversationPlaceholders(conversationID, message); rerr == nil {
					message = resolved
				}
			}
		}
	}
	h.applyEscalatedAuthor(st)
	h.logger.Info("light turn escalated; re-running the same user message as an investigation",
		zap.String("conversationId", conversationID), zap.String("role", st.Name))
	if progress != nil {
		progress("progress", "Switched to the investigation agent ("+displayRole(st.Name)+"); continuing with your request...", map[string]interface{}{
			"conversationId": conversationID,
			"source":         "agent_phase",
			"agentPhase":     database.AgentPhaseInvestigation,
			"roleName":       st.Name,
		})
	}
	return run()
}

// applyEscalatedAuthor makes the assistant message's author role the role that actually produces the answer after
// an escalation re-run, and (when the investigation role has framework tools) gives the re-run its participant
// workspace id. A light turn never had one. participants.role_name follows the last role used; the message's own
// role_name is what the UI shows.
func (h *AgentHandler) applyEscalatedAuthor(st *singleTurnRole) {
	prep := st.Prep
	if prep == nil {
		return
	}
	prep.RoleName, prep.Phase = st.Name, st.Phase
	prep.RoleTools, prep.RoleProfile = st.Tools, st.Profile
	prep.ParticipantID = ""
	if h.db == nil || prep.AssistantMessageID == "" {
		return
	}
	if err := h.db.SetMessageAuthorRole(prep.AssistantMessageID, displayRole(st.Name)); err != nil && h.logger != nil {
		h.logger.Warn("failed to update the author role after escalation", zap.String("messageId", prep.AssistantMessageID), zap.Error(err))
	}
	prep.ActingParticipantID = h.db.MessageParticipantID(prep.AssistantMessageID)
	if !st.Profile.DisableFrameworkTools {
		prep.ParticipantID = h.db.MessageParticipantID(prep.AssistantMessageID)
	}
}

func displayRole(name string) string {
	if strings.TrimSpace(name) == "" {
		return "default"
	}
	return name
}
