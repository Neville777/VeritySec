package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/modelready"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
)

// Error codes of the model-switch / retry contract. All of them are returned before any database write.
const (
	CodeUnknownAIChannel         = "unknown_ai_channel"
	CodeChannelNotPermitted      = "channel_not_permitted"
	CodeProviderPolicyRestricted = "provider_policy_restricted"
	CodeChannelUnavailable       = "channel_unavailable"
	CodeRetryTargetInvalid       = "retry_target_invalid"
	CodeRetryNotSupported        = "retry_not_supported"
	CodeConversationBusy         = "conversation_busy"
)

// TurnError is a request-level failure with an HTTP status and a stable machine-readable code.
type TurnError struct {
	Status  int
	Code    string
	Message string
	cause   error
}

func (e *TurnError) Error() string { return e.Message }
func (e *TurnError) Unwrap() error { return e.cause }

func newTurnError(status int, code, format string, args ...any) *TurnError {
	return &TurnError{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

// turnErrorBody is the JSON body of an error response: {"error": ..., "code": ...} (code only for typed errors).
func turnErrorBody(err error, fallback string) gin.H {
	var te *TurnError
	if errors.As(err, &te) {
		return gin.H{"error": te.Message, "code": te.Code}
	}
	return gin.H{"error": fallback}
}

// ModelReadinessSource exposes ONLY the cached readiness verdict of a channel. It never contacts a provider.
type ModelReadinessSource interface {
	CachedCompatibility(ctx context.Context, channelID string) (modelready.CheckResult, bool)
}

// ChannelPermission decides whether a user may use an AI channel. The default allows every user with chat:write.
type ChannelPermission func(session security.Session, channelID string) bool

// ChannelCatalog resolves, authorises and describes AI channels for model switching. It owns no state besides
// its dependencies, so the agent and conversation handlers can each hold one.
type ChannelCatalog struct {
	cfg        func() *config.Config
	readiness  ModelReadinessSource
	permission ChannelPermission
	byok       *BYOKHandler
}

// NewChannelCatalog builds the shared channel catalog used by model switching.
func NewChannelCatalog(cfg func() *config.Config, readiness ModelReadinessSource, permission ChannelPermission, byok *BYOKHandler) *ChannelCatalog {
	return &ChannelCatalog{cfg: cfg, readiness: readiness, permission: permission, byok: byok}
}

// turnChannel is one resolved AI channel.
type turnChannel struct {
	ID       string
	Name     string
	Provider string
	Model    string
	Config   config.OpenAIConfig
	Explicit bool // the request named this channel (an empty id means the default channel)
}

func (c *ChannelCatalog) config() *config.Config {
	if c == nil || c.cfg == nil {
		return nil
	}
	return c.cfg()
}

func channelFromConfig(cfg *config.Config, id string, oa config.OpenAIConfig) *turnChannel {
	name := id
	if cfg != nil {
		if ch, ok := cfg.AI.Channels[id]; ok && strings.TrimSpace(ch.Name) != "" {
			name = strings.TrimSpace(ch.Name)
		}
	}
	return &turnChannel{ID: id, Name: name, Provider: strings.TrimSpace(oa.Provider), Model: strings.TrimSpace(oa.Model), Config: oa}
}

// Lookup resolves a channel id. An EMPTY id is the default channel. A non-empty id that names no channel is an
// error (unknown_ai_channel): it never silently falls back to the default channel.
func (c *ChannelCatalog) Lookup(channelID string) (*turnChannel, *TurnError) {
	cfg := c.config()
	if cfg == nil {
		return nil, newTurnError(http.StatusInternalServerError, "", "server configuration not loaded")
	}
	trimmed := strings.TrimSpace(channelID)
	if trimmed == "" {
		oa, id, ok := cfg.ResolveAIChannel("")
		if !ok {
			return nil, newTurnError(http.StatusBadRequest, CodeUnknownAIChannel, "AI channel does not exist: %s", id)
		}
		return channelFromConfig(cfg, id, oa), nil
	}
	if oa, id, ok := cfg.AI.ResolveChannel(trimmed); ok {
		tc := channelFromConfig(cfg, id, oa)
		tc.Explicit = true
		return tc, nil
	}
	// Legacy configs without ai.channels still serve the default channel from the top-level openai block.
	if config.NormalizeAIChannelID(trimmed) == config.NormalizeAIChannelID(cfg.AI.DefaultChannel) || (cfg.AI.DefaultChannel == "" && config.NormalizeAIChannelID(trimmed) == "default") {
		if oa, id, ok := cfg.ResolveAIChannel(""); ok {
			tc := channelFromConfig(cfg, id, oa)
			tc.Explicit = true
			return tc, nil
		}
	}
	return nil, newTurnError(http.StatusBadRequest, CodeUnknownAIChannel, "AI channel does not exist: %s", config.NormalizeAIChannelID(trimmed))
}

// Permitted reports whether the session may use the channel.
func (c *ChannelCatalog) Permitted(session security.Session, channelID string) bool {
	if !session.Permissions["chat:write"] {
		return false
	}
	if c != nil && c.permission != nil {
		return c.permission(session, channelID)
	}
	return true
}

// keyAvailable reports whether the channel can authenticate for this user (channel key, custom auth headers or BYOK).
func (c *ChannelCatalog) keyAvailable(tc *turnChannel, userID string) bool {
	if strings.TrimSpace(tc.Config.APIKey) != "" || len(tc.Config.Headers) > 0 {
		return true
	}
	if c != nil && c.byok != nil && userID != "" {
		if key, err := c.byok.ResolveKey(userID, normalizeBYOKProvider(tc.Config.Provider)); err == nil && strings.TrimSpace(key) != "" {
			return true
		}
	}
	return false
}

// Readiness returns the cached readiness of the channel (never probes a provider).
func (c *ChannelCatalog) Readiness(ctx context.Context, tc *turnChannel) (overall string, reason *string, checkedAt *string, policyRestricted bool) {
	overall = string(modelready.StatusNotChecked)
	if c == nil || c.readiness == nil {
		return overall, nil, nil, false
	}
	res, ok := c.readiness.CachedCompatibility(ctx, tc.ID)
	if !ok {
		return overall, nil, nil, false
	}
	overall = string(res.Status)
	if res.Reason != "" {
		r := string(res.Reason)
		reason = &r
	}
	if !res.CheckedAt.IsZero() {
		t := res.CheckedAt.UTC().Format(time.RFC3339)
		checkedAt = &t
	}
	return overall, reason, checkedAt, res.Status == modelready.StatusPolicyRestricted
}

// BlockedReason is why switching to the channel would be refused ("" = it would not).
func (c *ChannelCatalog) BlockedReason(ctx context.Context, tc *turnChannel, session security.Session) string {
	if !c.Permitted(session, tc.ID) {
		return "channel_not_permitted"
	}
	if !c.keyAvailable(tc, session.UserID) {
		return "no_api_key"
	}
	if _, _, _, restricted := c.Readiness(ctx, tc); restricted {
		return "provider_policy_restricted"
	}
	return ""
}

// ValidateSwitch checks that an explicit user choice of channel may serve a turn. It is read-only.
func (c *ChannelCatalog) ValidateSwitch(ctx context.Context, tc *turnChannel, session security.Session) *TurnError {
	switch c.BlockedReason(ctx, tc, session) {
	case "channel_not_permitted":
		return newTurnError(http.StatusForbidden, CodeChannelNotPermitted, "you may not use AI channel %s", tc.ID)
	case "no_api_key":
		return newTurnError(http.StatusConflict, CodeChannelUnavailable, "AI channel %s has no API key available for you", tc.ID)
	case "provider_policy_restricted":
		return newTurnError(http.StatusConflict, CodeProviderPolicyRestricted, "AI channel %s was recently verified as policy restricted for this workload; choose another model", tc.ID)
	}
	return nil
}

type switchCandidate struct {
	ChannelID       string         `json:"channelId"`
	ChannelName     string         `json:"channelName"`
	Provider        string         `json:"provider"`
	Model           string         `json:"model"`
	IsCurrent       bool           `json:"isCurrent"`
	IsDefault       bool           `json:"isDefault"`
	Readiness       candidateReady `json:"readiness"`
	Pricing         candidatePrice `json:"pricing"`
	RoleAfterSwitch string         `json:"roleAfterSwitch"`
	BlockedReason   *string        `json:"blockedReason"`
}

type candidateReady struct {
	Overall   string  `json:"overall"`
	Reason    *string `json:"reason"`
	CheckedAt *string `json:"checkedAt"`
}

type candidatePrice struct {
	PriceKnown          bool     `json:"priceKnown"`
	Free                bool     `json:"free"`
	InputUSDPerMillion  *float64 `json:"inputUsdPerMillion"`
	OutputUSDPerMillion *float64 `json:"outputUsdPerMillion"`
}

type switchCurrent struct {
	ChannelID string `json:"channelId"`
	Model     string `json:"model"`
}

// Candidates lists the channels the session may use, with cached readiness and pricing.
func (c *ChannelCatalog) Candidates(ctx context.Context, session security.Session, current *database.Participant, role string) ([]switchCandidate, *switchCurrent) {
	cfg := c.config()
	if cfg == nil {
		return []switchCandidate{}, nil
	}
	ids := make([]string, 0, len(cfg.AI.Channels))
	for id := range cfg.AI.Channels {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	_, defaultID, _ := cfg.ResolveAIChannel("")
	out := make([]switchCandidate, 0, len(ids))
	var cur *switchCurrent
	if current != nil {
		cur = &switchCurrent{ChannelID: current.ChannelID, Model: current.Model}
	}
	for _, id := range ids {
		oa, rid, ok := cfg.AI.ResolveChannel(id)
		if !ok {
			continue
		}
		tc := channelFromConfig(cfg, rid, oa)
		if !c.Permitted(session, rid) {
			continue // only channels the user may use are offered
		}
		overall, reason, checkedAt, _ := c.Readiness(ctx, tc)
		cand := switchCandidate{
			ChannelID: rid, ChannelName: tc.Name, Provider: tc.Provider, Model: tc.Model,
			IsCurrent:       current != nil && current.ChannelID == rid && strings.EqualFold(current.Model, tc.Model),
			IsDefault:       rid == defaultID,
			Readiness:       candidateReady{Overall: overall, Reason: reason, CheckedAt: checkedAt},
			RoleAfterSwitch: role,
		}
		if pr, _, found := cfg.AI.LookupPricing(tc.Model); found && pr.Priced() {
			in, outp := pr.InputUSDPerMillion, pr.OutputUSDPerMillion
			cand.Pricing = candidatePrice{PriceKnown: true, Free: pr.Free, InputUSDPerMillion: &in, OutputUSDPerMillion: &outp}
		}
		if br := c.BlockedReason(ctx, tc, session); br != "" {
			cand.BlockedReason = &br
		}
		out = append(out, cand)
	}
	return out, cur
}

// SetChannelCatalog wires the shared channel catalog into the agent handler.
func (h *AgentHandler) SetChannelCatalog(c *ChannelCatalog) { h.catalog = c }

func (h *AgentHandler) channelCatalogOrDefault() *ChannelCatalog {
	if h.catalog != nil {
		return h.catalog
	}
	return NewChannelCatalog(func() *config.Config { return h.config }, nil, nil, h.byokHandler)
}

// SetChannelCatalog wires the shared channel catalog into the conversation handler.
func (h *ConversationHandler) SetChannelCatalog(c *ChannelCatalog) { h.catalog = c }

// GetConversationParticipants GET /api/conversations/:id/participants. Route access (chat:read and conversation
// access) is enforced by the RBAC middleware like every /conversations/:id route.
func (h *ConversationHandler) GetConversationParticipants(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if ok, err := h.db.ConversationExists(id); err != nil || !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "conversation not found"})
		return
	}
	participants, err := h.db.ListParticipants(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list participants"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"participants": participants})
}

// GetSwitchCandidates GET /api/conversations/:id/switch-candidates. Readiness comes from the cache only.
func (h *ConversationHandler) GetSwitchCandidates(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	session, ok := security.CurrentSession(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	conv, err := h.db.GetConversationLite(id)
	if err != nil || conv == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "conversation not found"})
		return
	}
	catalog := h.catalog
	if catalog == nil {
		c.JSON(http.StatusOK, gin.H{"current": nil, "candidates": []switchCandidate{}})
		return
	}
	current, _ := h.db.LastAssistantAuthor(id, "")
	role := strings.TrimSpace(conv.RoleName)
	if role == "" {
		role = "default"
	}
	candidates, cur := catalog.Candidates(c.Request.Context(), session, current, role)
	if cur == nil {
		// No assistant message yet: the conversation will run on the default channel.
		for i := range candidates {
			if candidates[i].IsDefault {
				cur = &switchCurrent{ChannelID: candidates[i].ChannelID, Model: candidates[i].Model}
				candidates[i].IsCurrent = true
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{"current": cur, "candidates": candidates})
}

// authorForMessage returns the author object of an assistant message (nil when it has none).
func (h *AgentHandler) authorForMessage(messageID string) *database.MessageAuthor {
	if h == nil || h.db == nil || messageID == "" {
		return nil
	}
	msgs, err := h.db.GetMessagesLite(h.messageConversationID(messageID))
	if err != nil {
		return nil
	}
	for i := range msgs {
		if msgs[i].ID == messageID {
			return msgs[i].Author
		}
	}
	return nil
}

func (h *AgentHandler) messageConversationID(messageID string) string {
	var id string
	_ = h.db.QueryRow(`SELECT conversation_id FROM messages WHERE id = ?`, messageID).Scan(&id)
	return id
}
