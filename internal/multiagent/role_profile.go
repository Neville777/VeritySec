package multiagent

import (
	"context"
	"strings"
)

// RoleProfile carries per-role agent shaping from the chat handler to the Eino single-agent runner.
// The zero value changes nothing: the built-in instruction and framework tools are used as before.
type RoleProfile struct {
	// SystemPrompt replaces the built-in single-agent base instruction when non-empty.
	SystemPrompt string
	// DisableFrameworkTools drops the framework file/shell/skill tools and plan tasks.
	DisableFrameworkTools bool
}

type roleProfileKey struct{}

// WithRoleProfile attaches p to ctx. A zero profile returns ctx unchanged.
func WithRoleProfile(ctx context.Context, p RoleProfile) context.Context {
	p.SystemPrompt = strings.TrimSpace(p.SystemPrompt)
	if p == (RoleProfile{}) {
		return ctx
	}
	return context.WithValue(ctx, roleProfileKey{}, p)
}

// RoleProfileFromContext returns the profile attached by WithRoleProfile, or the zero profile.
func RoleProfileFromContext(ctx context.Context) RoleProfile {
	if ctx == nil {
		return RoleProfile{}
	}
	p, _ := ctx.Value(roleProfileKey{}).(RoleProfile)
	return p
}
