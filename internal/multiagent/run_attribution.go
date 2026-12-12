package multiagent

import (
	"context"
	"sync"

	"veritysec/internal/agent"
)

// RunAttribution lets the caller of a run learn which channel/model actually served it and attributes every
// model call to the assistant message of the run. A same-run model failover switches the serving model for
// exactly the call that failed over: the usage of that call is billed to the failover model, not the primary.
type RunAttribution struct {
	// MessageID is the assistant message the run's model calls belong to.
	MessageID string

	mu       sync.Mutex
	override *ModelCallInfo
	last     ModelCallInfo
	hasLast  bool
}

type runAttributionKey struct{}

// WithRunAttribution registers a RunAttribution on the run context.
func WithRunAttribution(ctx context.Context, a *RunAttribution) context.Context {
	if a == nil {
		return ctx
	}
	return context.WithValue(ctx, runAttributionKey{}, a)
}

func runAttributionFrom(ctx context.Context) *RunAttribution {
	if ctx == nil {
		return nil
	}
	a, _ := ctx.Value(runAttributionKey{}).(*RunAttribution)
	return a
}

// noteFailover records that the next completed model call was served by info (a failover channel).
func (a *RunAttribution) noteFailover(info ModelCallInfo) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.override = &info
	a.mu.Unlock()
}

// resolve returns the info to bill one completed call to: the failover model when a failover happened for this
// call, otherwise base. The override is consumed so later calls go back to the primary.
func (a *RunAttribution) resolve(base ModelCallInfo) ModelCallInfo {
	if a == nil {
		return base
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	info := base
	if a.override != nil {
		info = *a.override
		a.override = nil
	}
	info.MessageID = a.MessageID
	a.last, a.hasLast = info, true
	return info
}

// Served returns the channel/model that served the last completed model call of the run.
func (a *RunAttribution) Served() (ModelCallInfo, bool) {
	if a == nil {
		return ModelCallInfo{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.last, a.hasLast
}

// runProducerFromArgs is the trace label of the model serving a run.
func runProducerFromArgs(args *einoADKRunLoopArgs) string {
	if args == nil {
		return ""
	}
	return agent.Producer{Provider: args.ProviderName, ChannelID: args.ChannelID, Model: args.ModelName}.String()
}
