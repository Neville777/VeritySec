package config

import "strings"

// DefaultInvestigationRole is the role an escalated conversation receives when the
// channel does not configure investigation_role.
const DefaultInvestigationRole = "default"

// ChannelDefaultRole returns the role a NEW conversation on the channel starts with.
// ok is false when the channel is unknown or has no default_role configured; callers
// must then keep today's behaviour (no light phase, no role override).
// An empty channelID resolves to ai.default_channel.
func (c AIConfig) ChannelDefaultRole(channelID string) (role string, ok bool) {
	ch, found := c.channel(channelID)
	if !found {
		return "", false
	}
	role = strings.TrimSpace(ch.DefaultRole)
	return role, role != ""
}

// ChannelInvestigationRole returns the role granted on escalation for the channel,
// falling back to DefaultInvestigationRole.
func (c AIConfig) ChannelInvestigationRole(channelID string) string {
	if ch, found := c.channel(channelID); found {
		if r := strings.TrimSpace(ch.InvestigationRole); r != "" {
			return r
		}
	}
	return DefaultInvestigationRole
}

func (c AIConfig) channel(channelID string) (AIChannelConfig, bool) {
	id := NormalizeAIChannelID(channelID)
	if strings.TrimSpace(channelID) == "" {
		id = NormalizeAIChannelID(c.DefaultChannel)
	}
	if id == "" {
		id = "default"
	}
	ch, ok := c.Channels[id]
	return ch, ok
}

// IsChannelManagedRole reports whether name is the default_role or investigation_role of any
// channel. Conversations whose persisted role is channel-managed keep that role when a later
// request carries no explicit role, so an escalated conversation does not fall back to the
// built-in agent just because the UI role selector was left empty.
func (c AIConfig) IsChannelManagedRole(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || strings.EqualFold(name, DefaultInvestigationRole) {
		return false
	}
	for _, ch := range c.Channels {
		if strings.TrimSpace(ch.DefaultRole) == name || strings.TrimSpace(ch.InvestigationRole) == name {
			return true
		}
	}
	return false
}
