package handler

import (
	"context"
	"net/http"
	"strings"

	"veritysec/internal/audit"
	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/escalation"
	"veritysec/internal/modelready"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
)

// NewEscalator builds the server-side escalation decision maker from live state: roles and
// channel settings are read from the (hot-reloadable) config on every decision, and the
// provider gate only consults the existing model-readiness cache (it never probes).
func (h *ConfigHandler) NewEscalator(db *database.DB, auditSvc *audit.Service) *escalation.Escalator {
	gate := escalation.ReadinessGate{
		ResolveChannel: func(ch string) (config.OpenAIConfig, string, bool) {
			h.mu.RLock()
			defer h.mu.RUnlock()
			return h.config.ResolveAIChannel(ch)
		},
		BuildWorkload: func(ctx context.Context, orchestration, _ string) (*modelready.Workload, error) {
			h.mu.RLock()
			b := h.workloadBuilder
			h.mu.RUnlock()
			if b == nil {
				return nil, nil
			}
			return b(ctx, orchestration)
		},
	}
	return &escalation.Escalator{
		Store: db,
		Roles: escalation.RolesFromConfig(func() map[string]config.RoleConfig {
			h.mu.RLock()
			defer h.mu.RUnlock()
			out := make(map[string]config.RoleConfig, len(h.config.Roles))
			for k, v := range h.config.Roles {
				out[k] = v
			}
			return out
		}),
		Gate:  &lazyGate{h: h, base: gate},
		Audit: escalation.ServiceAuditor{Svc: auditSvc},
		Init: &escalation.DBEnvironmentInitializer{
			DB: db,
			PolicyDefaults: database.DefaultPolicyDefaults{
				RunTokenBudget: h.config.Agent.RunTokenBudget,
			},
			Logger: h.logger,
		},
		InvestigationRole: func(channel string) string {
			h.mu.RLock()
			defer h.mu.RUnlock()
			return h.config.AI.ChannelInvestigationRole(channel)
		},
	}
}

// lazyGate fills in the readiness checker at decision time (it is created lazily by the
// readiness endpoint). With no checker there is no cached verdict, so nothing blocks.
type lazyGate struct {
	h    *ConfigHandler
	base escalation.ReadinessGate
}

func (g *lazyGate) CachedVerdict(ctx context.Context, channel, orchestration, role string) (modelready.Status, bool) {
	g.h.mu.RLock()
	checker := g.h.readiness
	g.h.mu.RUnlock()
	b := g.base
	b.Checker = checker
	return b.CachedVerdict(ctx, channel, orchestration, role)
}

// SetEscalator wires the escalation decision maker used by StartInvestigation.
func (h *ConversationHandler) SetEscalator(e *escalation.Escalator) { h.escalator = e }

type startInvestigationRequest struct {
	Reason        string `json:"reason"`
	TargetSummary string `json:"target_summary"`
	ChannelID     string `json:"channel_id"`
}

// StartInvestigation POST /api/conversations/:id/start-investigation
// The user explicitly asks to move a light conversation to the investigation agent. The
// server decides (permissions, environment, role, provider); the body is only a proposal.
// Responds with the escalation Decision JSON (HTTP 200 when allowed, 4xx otherwise).
func (h *ConversationHandler) StartInvestigation(c *gin.Context) {
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	if h.escalator == nil {
		c.JSON(http.StatusServiceUnavailable, escalation.Decision{Reason: escalation.ReasonPersistenceFailed, Detail: "escalation is not configured"})
		return
	}
	var req startInvestigationRequest
	_ = c.ShouldBindJSON(&req) // body is optional for the button
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "Started by the user from the chat page"
	}
	dec := h.escalator.Decide(c.Request.Context(), escalation.Request{
		ConversationID: c.Param("id"),
		Reason:         reason,
		TargetSummary:  req.TargetSummary,
		Channel:        strings.TrimSpace(req.ChannelID),
		Source:         "user",
		Principal:      principalFromSession(session),
	})
	c.JSON(decisionHTTPStatus(dec), dec)
}

func principalFromSession(s security.Session) authctx.Principal {
	return authctx.NewPrincipalWithScopes(s.UserID, s.Username, s.Scope, s.Permissions, s.PermissionScopes)
}

func decisionHTTPStatus(d escalation.Decision) int {
	if d.Allowed {
		return http.StatusOK
	}
	switch d.Reason {
	case escalation.ReasonInvalidRequest:
		return http.StatusBadRequest
	case escalation.ReasonConversationNotFound:
		return http.StatusNotFound
	case escalation.ReasonUnauthorized, escalation.ReasonEnvironmentForbidden:
		return http.StatusForbidden
	case escalation.ReasonPersistenceFailed:
		return http.StatusInternalServerError
	default: // role missing/disabled, provider_policy_restricted, environment_unavailable
		return http.StatusConflict
	}
}
