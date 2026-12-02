package multiagent

import (
	"strings"

	"veritysec/internal/llm"
	"veritysec/internal/provider"

	"github.com/cloudwego/eino/adk"
	"go.uber.org/zap"
)

// isThinkingBlockSignatureError detects the Anthropic API error that occurs
// when a thinking block's cryptographic signature no longer matches the
// conversation prefix.
func isThinkingBlockSignatureError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "Invalid signature in thinking block") ||
		strings.Contains(msg, "invalid_request_error") && strings.Contains(msg, "thinking") && strings.Contains(msg, "signature")
}

// thinkingBlockRecoveryResult is the outcome of the thinking-block-specific
// recovery handler.
type thinkingBlockRecoveryResult struct {
	Handled     bool
	RestartMsgs []adk.Message
}

// attemptThinkingBlockRecovery tries to salvage a run that failed with a
// thinking block signature error.  It strips all reasoning blocks from the
// accumulated agentic messages and returns them as restart messages.
//
// Because the tool results are already in the accumulated messages (the agent
// loop received them before the model call failed), no tools need to be
// re-executed.
//
// This path is defense-in-depth: the API-level drop_block setting and the
// provider-aware middleware should prevent this error from reaching the run
// loop.  If both fail, this handler catches it.
func attemptThinkingBlockRecovery(
	runErr error,
	args *einoADKRunLoopArgs,
	baseMsgs []adk.Message,
	accumulated []adk.Message,
	baseCount int,
	providerName string,
	logger *zap.Logger,
) thinkingBlockRecoveryResult {
	if !isThinkingBlockSignatureError(runErr) {
		return thinkingBlockRecoveryResult{}
	}
	if logger != nil {
		logger.Warn("thinking block signature error caught by recovery handler; stripping reasoning blocks and retrying",
			zap.Error(runErr),
		)
	}

	// Use accumulated messages if we have them (tool results already received)
	msgs := accumulated
	if len(msgs) <= baseCount {
		msgs = baseMsgs
	}

	// Convert to agentic messages, strip reasoning blocks, convert back
	agenticMsgs := EinoMessagesToAgentic(msgs)
	reg := provider.NewRegistry()
	adapter := reg.Get(providerName)
	if adapter.HasSignedState(agenticMsgs) {
		agenticMsgs = adapter.PrepareAfterReduction(agenticMsgs, 0, 0)
	}
	// Also use the llm-level filter as a safety net
	agenticMsgs = llm.FilterInvalidatedThinkingBlocks(agenticMsgs)

	cleaned := AgenticMessagesToEino(agenticMsgs)
	return thinkingBlockRecoveryResult{
		Handled:     true,
		RestartMsgs: cleaned,
	}
}
