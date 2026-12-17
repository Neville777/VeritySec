package handler

import (
	"path/filepath"
	"testing"

	"veritysec/internal/config"
	"veritysec/internal/database"

	"go.uber.org/zap"
)

func channelResolutionTestConfig() *config.Config {
	return &config.Config{
		OpenAI: config.OpenAIConfig{
			Provider: "claude",
			APIKey:   "claude-key",
			BaseURL:  "https://api.anthropic.com",
			Model:    "claude-opus",
		},
		AI: config.AIConfig{
			DefaultChannel: "anthropic",
			Channels: map[string]config.AIChannelConfig{
				"anthropic": {
					Name: "Anthropic Claude", Provider: "claude", APIKey: "claude-key",
					BaseURL: "https://api.anthropic.com", Model: "claude-opus",
				},
				"silkcompute": {
					Name: "Silk Compute", Provider: "silkcompute", APIKey: "deepseek-key",
					BaseURL: "https://api.silkcompute.com/v1", Model: "deepseek-v4.1-flash-1214",
				},
			},
		},
	}
}

func channelResolutionTestConversation(t *testing.T, db *database.DB, channelID string) string {
	t.Helper()
	conv, err := db.CreateConversation("channel test", database.ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := db.AddMessage(conv.ID, "assistant", "ok", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AssignAssistantAuthor(msg.ID, conv.ID, database.ParticipantInput{
		ChannelID: channelID, ChannelName: channelID, Provider: channelID, Model: channelID, RoleName: "default",
	}); err != nil {
		t.Fatal(err)
	}
	return conv.ID
}

func TestResolveAIChannelConfigPrecedence(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "channels.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cfg := channelResolutionTestConfig()
	convID := channelResolutionTestConversation(t, db, "silkcompute")

	if oa, id, ok := resolveAIChannelConfig(cfg, db, convID, "anthropic"); !ok || id != "anthropic" || oa.Model != "claude-opus" {
		t.Fatalf("explicit channel precedence failed: id=%q model=%q ok=%v", id, oa.Model, ok)
	}
	if oa, id, ok := resolveAIChannelConfig(cfg, db, convID, ""); !ok || id != "silkcompute" || oa.Model != "deepseek-v4.1-flash-1214" {
		t.Fatalf("conversation channel resolution failed: id=%q model=%q ok=%v", id, oa.Model, ok)
	}
	if oa, id, ok := resolveAIChannelConfig(cfg, db, "", ""); !ok || id != "anthropic" || oa.Model != "claude-opus" {
		t.Fatalf("default channel resolution failed: id=%q model=%q ok=%v", id, oa.Model, ok)
	}

	oa, id, ok := resolveAIChannelConfig(cfg, db, convID, "removed-channel")
	if ok || id != "removed-channel" || oa.APIKey != "" {
		t.Fatalf("unknown explicit channel must fail closed: id=%q key=%q ok=%v", id, oa.APIKey, ok)
	}

	cfg.AI.Channels = map[string]config.AIChannelConfig{"anthropic": cfg.AI.Channels["anthropic"]}
	oa, id, ok = resolveAIChannelConfig(cfg, db, convID, "")
	if ok || id != "silkcompute" || oa.APIKey != "" {
		t.Fatalf("removed conversation channel must fail closed: id=%q key=%q ok=%v", id, oa.APIKey, ok)
	}
}

func TestAuditLLMConfigForConversationUsesServingChannel(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "audit.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cfg := channelResolutionTestConfig()
	convID := channelResolutionTestConversation(t, db, "silkcompute")
	h := &AgentHandler{db: db, config: cfg}

	got := h.auditLLMConfigForConversation(convID)
	if got.ChannelID != "silkcompute" || got.Model != "deepseek-v4.1-flash-1214" || got.APIKey != "deepseek-key" {
		t.Fatalf("audit model did not follow conversation channel: channel=%q model=%q", got.ChannelID, got.Model)
	}

	cfg.Hitl.AuditModel = config.OpenAIConfig{
		Provider: "openai", BaseURL: "https://audit.example/v1", APIKey: "audit-key", Model: "audit-model",
	}
	got = h.auditLLMConfigForConversation(convID)
	if got.Provider != "openai" || got.BaseURL != "https://audit.example/v1" || got.Model != "audit-model" || got.APIKey != "audit-key" {
		t.Fatalf("explicit audit model must override conversation channel: provider=%q model=%q", got.Provider, got.Model)
	}
}
