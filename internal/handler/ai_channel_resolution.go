package handler

import (
	"strings"

	"veritysec/internal/config"
	"veritysec/internal/database"
)

// resolveAIChannelConfig resolves the channel that should serve an auxiliary
// model call. An explicit channel wins; otherwise the conversation's last
// serving channel is used; otherwise the configured default channel. A named
// channel that cannot be resolved never silently falls through to a different
// provider.
func resolveAIChannelConfig(cfg *config.Config, db *database.DB, conversationID, explicitChannelID string) (config.OpenAIConfig, string, bool) {
	if cfg == nil {
		return config.OpenAIConfig{}, "", false
	}
	id := strings.TrimSpace(explicitChannelID)
	if id == "" && db != nil && strings.TrimSpace(conversationID) != "" {
		if author, err := db.LastAssistantAuthor(conversationID, ""); err == nil && author != nil {
			id = strings.TrimSpace(author.ChannelID)
		}
	}
	if id == "" {
		return cfg.ResolveAIChannel("")
	}
	if oa, resolvedID, ok := cfg.AI.ResolveChannel(id); ok {
		return oa, resolvedID, true
	}
	normalized := config.NormalizeAIChannelID(id)
	if normalized == config.NormalizeAIChannelID(cfg.AI.DefaultChannel) || (strings.TrimSpace(cfg.AI.DefaultChannel) == "" && normalized == "default") {
		if oa, resolvedID, ok := cfg.ResolveAIChannel(""); ok {
			return oa, resolvedID, true
		}
	}
	return config.OpenAIConfig{}, normalized, false
}
