package provider

import "github.com/cloudwego/eino/schema"

// GenericAdapter is the default for providers without special
// conversation-state requirements.
type GenericAdapter struct{}

func (a *GenericAdapter) Name() string { return "generic" }

func (a *GenericAdapter) HasSignedState([]*schema.AgenticMessage) bool {
	return false
}

func (a *GenericAdapter) PrepareAfterReduction(
	msgs []*schema.AgenticMessage, _, _ int,
) []*schema.AgenticMessage {
	return msgs
}
