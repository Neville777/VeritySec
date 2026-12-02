package multiagent

import (
	"context"

	"veritysec/internal/provider"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/schema"
)

// providerAwareReductionMiddleware runs after the Eino reduction middleware and
// applies provider-specific cleanup.  For Anthropic this means stripping
// thinking blocks whose signatures were invalidated by the reduction's in-place
// modifications to earlier messages.
//
// This is the proactive client-side path; the API-level drop_block setting
// is the defensive server-side fallback.
type providerAwareReductionMiddleware struct {
	*adk.TypedBaseChatModelAgentMiddleware[*schema.AgenticMessage]
	adapter provider.Adapter
}

func newProviderAwareReductionMiddleware(providerName string) *providerAwareReductionMiddleware {
	reg := provider.NewRegistry()
	return &providerAwareReductionMiddleware{
		adapter: reg.Get(providerName),
	}
}

// BeforeModelRewriteState runs after the reduction middleware (which is earlier
// in the handler chain) has cleared or truncated tool results.  It detects
// whether the conversation now carries invalidated provider-specific state and
// cleans it up.
//
// BeforeModelRewriteState runs after the reduction middleware (earlier in the
// handler chain) has cleared or truncated tool results.  When the adapter
// reports signed state in the conversation, it strips invalidated blocks.
func (m *providerAwareReductionMiddleware) BeforeModelRewriteState(
	ctx context.Context,
	state *adk.TypedChatModelAgentState[*schema.AgenticMessage],
	mc *adk.TypedModelContext[*schema.AgenticMessage],
) (context.Context, *adk.TypedChatModelAgentState[*schema.AgenticMessage], error) {
	if m.adapter == nil || len(state.Messages) == 0 {
		return ctx, state, nil
	}
	if !m.adapter.HasSignedState(state.Messages) {
		return ctx, state, nil
	}
	state.Messages = m.adapter.PrepareAfterReduction(state.Messages, 0, 0)
	return ctx, state, nil
}
