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
}

func newSingleTurnRole(prep *multiAgentPrepared, channel string) *singleTurnRole {
	return &singleTurnRole{Name: prep.RoleName, Phase: prep.Phase, Tools: prep.RoleTools, Profile: prep.RoleProfile, Channel: channel}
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

func displayRole(name string) string {
	if strings.TrimSpace(name) == "" {
		return "default"
	}
	return name
}
