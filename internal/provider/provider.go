// Package provider defines the interface boundary between VeritySec's
// conversation pipeline and model-specific requirements.  Each model
// provider (Anthropic, Gemini, OpenAI-compatible, etc.) can return
// conversation state that must be preserved or safely recovered when
// the conversation prefix is modified by context reduction.
//
// The provider adapter tells the pipeline:
//   - whether a message carries provider-specific signed state
//   - how to safely prepare messages after context has been reduced
//   - how to recover when signed state becomes invalid
package provider

import "github.com/cloudwego/eino/schema"

// Adapter describes provider-specific conversation state rules.
type Adapter interface {
	// Name returns the provider identifier (e.g. "claude", "gemini").
	Name() string

	// HasSignedState reports whether any message in msgs carries
	// provider-specific state (such as a signed thinking block) that
	// is bound to the conversation prefix.
	HasSignedState(msgs []*schema.AgenticMessage) bool

	// PrepareAfterReduction is called after context reduction has modified
	// messages.  The adapter may filter, adjust, or annotate messages so
	// that the next model call is valid.  It receives the full message
	// slice and the index range [start, end) that was modified by
	// reduction.  It returns the (possibly modified) slice.
	PrepareAfterReduction(msgs []*schema.AgenticMessage, modifiedStart, modifiedEnd int) []*schema.AgenticMessage
}

// Registry maps provider names to their adapters.
type Registry struct {
	adapters map[string]Adapter
}

// NewRegistry creates a Registry pre-populated with known adapters.
func NewRegistry() *Registry {
	r := &Registry{adapters: make(map[string]Adapter)}
	r.Register(&AnthropicAdapter{})
	r.Register(&GenericAdapter{})
	return r
}

// Register adds an adapter.
func (r *Registry) Register(a Adapter) {
	r.adapters[a.Name()] = a
}

// Get returns the adapter for the given provider, falling back to
// GenericAdapter.
func (r *Registry) Get(provider string) Adapter {
	if a, ok := r.adapters[provider]; ok {
		return a
	}
	return &GenericAdapter{}
}
