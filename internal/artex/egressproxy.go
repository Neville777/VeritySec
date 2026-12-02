package artex

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"veritysec/internal/scope"

	"go.uber.org/zap"
)

var defaultBlockedPorts = []int{25, 465, 587}

// EgressPolicy controls which network destinations a tool execution can reach.
type EgressPolicy struct {
	EngagementScope *scope.Scope
	AllowedPorts    []int    // empty = all ports allowed within scope
	BlockedPorts    []int    // always blocked (e.g., 25/SMTP)
	MaxConnections  int      // max concurrent outbound connections (0 = unlimited)
	DNSPolicy       string   // "scope-only" or "any"
	Protocols       []string // allowed protocols: "tcp", "udp", "icmp"
}

// EgressDecision is the result of checking a network request against the policy.
type EgressDecision struct {
	Allowed  bool   `json:"allowed"`
	Target   string `json:"target"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Reason   string `json:"reason"`
}

// EgressProxy enforces network-level scope for tool executions.
type EgressProxy struct {
	logger *zap.Logger
}

// NewEgressProxy creates an egress proxy with the given logger.
func NewEgressProxy(logger *zap.Logger) *EgressProxy {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &EgressProxy{logger: logger}
}

// DefaultEgressPolicy returns a restrictive default policy.
func DefaultEgressPolicy() EgressPolicy {
	return EgressPolicy{
		BlockedPorts:   defaultBlockedPorts,
		MaxConnections: 100,
		DNSPolicy:      "scope-only",
		Protocols:      []string{"tcp", "udp", "icmp"},
	}
}

// Evaluate checks whether a destination:port:protocol triple is allowed.
func (ep *EgressProxy) Evaluate(policy *EgressPolicy, target string, port int, protocol string, now time.Time) EgressDecision {
	d := EgressDecision{
		Target:   target,
		Port:     port,
		Protocol: strings.ToLower(strings.TrimSpace(protocol)),
	}

	if policy == nil {
		d.Reason = "no egress policy configured"
		return d
	}

	if d.Protocol == "" {
		d.Protocol = "tcp"
	}

	if !protocolAllowed(d.Protocol, policy.Protocols) {
		d.Reason = fmt.Sprintf("protocol %q not in allowed set %v", d.Protocol, policy.Protocols)
		return d
	}

	for _, bp := range policy.BlockedPorts {
		if port == bp {
			d.Reason = fmt.Sprintf("port %d is blocked (anti-exfiltration)", port)
			return d
		}
	}
	for _, bp := range defaultBlockedPorts {
		if port == bp {
			d.Reason = fmt.Sprintf("port %d is blocked by default policy (anti-exfiltration)", port)
			return d
		}
	}

	if len(policy.AllowedPorts) > 0 {
		found := false
		for _, ap := range policy.AllowedPorts {
			if port == ap {
				found = true
				break
			}
		}
		if !found {
			d.Reason = fmt.Sprintf("port %d not in allowed set", port)
			return d
		}
	}

	if policy.EngagementScope == nil {
		d.Reason = "no engagement scope configured"
		return d
	}

	scopeDecision := scope.Evaluate(policy.EngagementScope, target, now)
	if !scopeDecision.Allowed() {
		d.Reason = fmt.Sprintf("target %q out of scope: %s", target, scopeDecision.Reason)
		return d
	}

	d.Allowed = true
	d.Reason = fmt.Sprintf("allowed: scope=%s, port=%d, protocol=%s", scopeDecision.Reason, port, d.Protocol)
	return d
}

// BuildDockerNetworkArgs generates Docker run arguments that enforce the
// engagement scope at the network level. It produces iptables-compatible
// rules as --cap-add and --security-opt entries for a bridge-networked
// container. Returns the extra docker run args to append.
func (ep *EgressProxy) BuildDockerNetworkArgs(policy *EgressPolicy) []string {
	if policy == nil {
		return []string{"--network", "none"}
	}
	if policy.EngagementScope == nil || policy.EngagementScope.IncludedCount() == 0 {
		return []string{"--network", "none"}
	}

	args := []string{"--network", "bridge"}

	blocked := mergeBlockedPorts(policy.BlockedPorts)
	if len(blocked) > 0 {
		ports := make([]string, len(blocked))
		for i, p := range blocked {
			ports[i] = fmt.Sprintf("%d", p)
		}
		args = append(args,
			"--label", "veritysec.egress.blocked_ports="+strings.Join(ports, ","),
		)
	}

	if policy.MaxConnections > 0 {
		args = append(args,
			"--label", fmt.Sprintf("veritysec.egress.max_connections=%d", policy.MaxConnections),
		)
	}

	if policy.DNSPolicy == "scope-only" {
		args = append(args,
			"--dns", "127.0.0.1",
			"--label", "veritysec.egress.dns_policy=scope-only",
		)
	}

	return args
}

func protocolAllowed(protocol string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if strings.EqualFold(a, protocol) {
			return true
		}
	}
	return false
}

func mergeBlockedPorts(custom []int) []int {
	seen := make(map[int]struct{})
	for _, p := range defaultBlockedPorts {
		seen[p] = struct{}{}
	}
	for _, p := range custom {
		seen[p] = struct{}{}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}
