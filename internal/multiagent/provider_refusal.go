package multiagent

import (
	"errors"

	"veritysec/internal/llm"

	"github.com/cloudwego/eino/adk"
)

// IsProviderRefusal reports whether err is (or wraps) a typed provider policy refusal
// (Anthropic stop_reason == "refusal"). Refusals are never retried and never failed over.
func IsProviderRefusal(err error) bool {
	_, ok := ProviderRefusal(err)
	return ok
}

// ProviderRefusal extracts the typed refusal from err, looking through the retry-exhausted wrapper.
func ProviderRefusal(err error) (*llm.RefusalError, bool) {
	if err == nil {
		return nil, false
	}
	if ref, ok := llm.AsRefusal(err); ok {
		return ref, true
	}
	var retryErr *adk.RetryExhaustedError
	if errors.As(err, &retryErr) && retryErr != nil && retryErr.LastErr != nil {
		return llm.AsRefusal(retryErr.LastErr)
	}
	return nil, false
}
