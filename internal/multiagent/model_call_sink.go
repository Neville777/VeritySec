package multiagent

import (
	"github.com/cloudwego/eino/schema"

	"veritysec/internal/config"
	"veritysec/internal/database"
)

// ModelCallInfo identifies the resolved channel that served a call.
type ModelCallInfo struct {
	Model     string
	Provider  string
	ChannelID string
	// MessageID is the assistant message the call is attributed to (empty = unknown).
	MessageID string
}

// ModelCallUsageSink receives the token usage of every model call, in order, within a run, plus
// the JSON size manifest recorded before that call (empty when none). The app sets it once at
// startup to persist per-call records. model and provider are those of the resolved per-request channel that
// actually served the call (not the startup default); they may be empty when unknown. Nil means no recording.
var ModelCallUsageSink func(conversationID string, callIndex int, usage *schema.TokenUsage, manifestJSON string, costUSD *float64, info ModelCallInfo)

// RecordModelCall prices one call once, with the pricing in effect now (a provider-reported cost wins and is the
// only cost stored), and persists it with the model/provider/channel that served it. History never changes when
// the pricing table is edited later.
func RecordModelCall(db *database.DB, ai config.AIConfig, conversationID string, callIndex int, usage *schema.TokenUsage, manifestJSON string, providerCost *float64, info ModelCallInfo) (config.CallCost, error) {
	pu, pc, pcached := 0, 0, 0
	if usage != nil {
		pu, pc, pcached = usage.PromptTokens, usage.CompletionTokens, usage.PromptTokenDetails.CachedTokens
	}
	cc := ai.CostForCall(info.Model, pu, pc, pcached, providerCost)
	err := db.RecordModelCallUsageFull(conversationID, callIndex, usage, manifestJSON, database.ModelCallRecord{
		Model: info.Model, Provider: info.Provider, ChannelID: info.ChannelID, MessageID: info.MessageID,
		CostUSD: cc.USD, CostSource: cc.Source,
		InputRate: cc.InputRate, OutputRate: cc.OutputRate, CachedRate: cc.CachedRate,
	})
	return cc, err
}
