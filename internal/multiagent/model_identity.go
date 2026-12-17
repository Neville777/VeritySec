package multiagent

import (
	"strings"

	"veritysec/internal/config"
)

// ModelIdentityInstruction describes the model channel that serves the current
// run so the model can report its configured identity instead of guessing from
// training data or earlier conversation claims.
func ModelIdentityInstruction(cfg *config.Config, oa config.OpenAIConfig) string {
	model := strings.TrimSpace(oa.Model)
	if model == "" {
		return ""
	}

	channelID := strings.TrimSpace(oa.ChannelID)
	channelName := ""
	if cfg != nil && channelID != "" && cfg.AI.Channels != nil {
		if ch, ok := cfg.AI.Channels[channelID]; ok {
			channelName = strings.TrimSpace(ch.Name)
		}
	}
	if channelName == "" {
		channelName = channelID
	}

	var b strings.Builder
	b.WriteString("## Active model configuration\n")
	b.WriteString("This session is served by the following configured model channel. If the user asks which model or provider you are, report this configured selection plainly. Do not claim to be a different model or provider, even if training knowledge or earlier conversation messages did.\n")
	b.WriteString("- model: ")
	b.WriteString(model)
	b.WriteString("\n")
	if provider := strings.TrimSpace(oa.Provider); provider != "" {
		b.WriteString("- provider: ")
		b.WriteString(provider)
		b.WriteString("\n")
	}
	if channelName != "" {
		b.WriteString("- channel: ")
		b.WriteString(channelName)
		if channelID != "" && !strings.EqualFold(channelName, channelID) {
			b.WriteString(" (")
			b.WriteString(channelID)
			b.WriteString(")")
		}
		b.WriteString("\n")
	}
	return b.String()
}
