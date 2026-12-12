package escalation

import (
	"context"
	"strings"

	"veritysec/internal/audit"
	"veritysec/internal/config"
	"veritysec/internal/modelready"
)

// RolesFromConfig adapts the loaded role map (read lazily so hot-reloaded roles apply).
func RolesFromConfig(get func() map[string]config.RoleConfig) Roles { return roleMap(get) }

type roleMap func() map[string]config.RoleConfig

func (g roleMap) RoleStatus(name string) (bool, bool) {
	name = strings.TrimSpace(name)
	m := g()
	if r, ok := m[name]; ok {
		return true, r.Enabled
	}
	for k, r := range m { // tolerate case differences in role names
		if strings.EqualFold(k, name) {
			return true, r.Enabled
		}
	}
	return false, false
}

// ReadinessGate implements ProviderGate on top of the modelready cache. It only calls
// Checker.CachedCompatibility, which never contacts the provider.
type ReadinessGate struct {
	Checker *modelready.Checker
	// ResolveChannel maps a channel id ("" = default) to its model config
	// (config.Config.ResolveAIChannel).
	ResolveChannel func(channel string) (cfg config.OpenAIConfig, id string, ok bool)
	// BuildWorkload builds the investigation workload (system prompt + tools) the
	// readiness check cached against; same builder as the readiness endpoint. The role is
	// passed so a per-role workload can be built; the shipped builder ignores it.
	BuildWorkload func(ctx context.Context, orchestration, role string) (*modelready.Workload, error)
}

func (g ReadinessGate) CachedVerdict(ctx context.Context, channel, orchestration, role string) (modelready.Status, bool) {
	if g.Checker == nil || g.ResolveChannel == nil || g.BuildWorkload == nil {
		return "", false
	}
	cfg, id, ok := g.ResolveChannel(channel)
	if !ok {
		return "", false
	}
	cfg.APIKey = config.ExpandEnv(cfg.APIKey)
	cfg.BaseURL = config.ExpandEnv(cfg.BaseURL)
	cfg.Model = config.ExpandEnv(cfg.Model)
	w, err := g.BuildWorkload(ctx, orchestration, role)
	if err != nil || w == nil {
		return "", false
	}
	res, found := g.Checker.CachedCompatibility(cfg, id, w)
	if !found {
		return "", false
	}
	return res.Status, true
}

// ServiceAuditor writes escalation events through the platform audit service
// (category "conversation"). It has no HTTP context; the actor is the username.
type ServiceAuditor struct{ Svc *audit.Service }

func (a ServiceAuditor) Record(e Event) {
	if a.Svc == nil {
		return
	}
	a.Svc.RecordSystem(audit.Entry{
		Category: "conversation", Action: e.Action, Result: e.Result, Actor: e.Actor,
		ResourceType: "conversation", ResourceID: e.ConversationID, Message: e.Message, Detail: e.Detail,
	})
}
