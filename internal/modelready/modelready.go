// Package modelready implements the layered model readiness model:
//
//	connectivity  - can we reach the provider and authenticate (no tokens spent)
//	capability    - can the model answer a tiny prompt
//	compatibility - can the model accept THIS application's real workload
//	                (real system prompt + real tool schemas); on demand, cached
//
// A provider that answers a trivial prompt may still refuse the application's
// pentest workload (policy_restricted), so the layers are reported separately and
// the overall state is the worst of the layers that were actually checked.
package modelready

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"

	"veritysec/internal/config"

	"github.com/cloudwego/eino/schema"
	"go.uber.org/zap"
)

// Status is the state of one check (and of the overall result).
type Status string

const (
	StatusReady            Status = "ready"
	StatusDegraded         Status = "degraded"
	StatusUnavailable      Status = "unavailable"
	StatusPolicyRestricted Status = "policy_restricted"
	// StatusNotChecked is never a failure; it states honestly that a layer was not tested.
	StatusNotChecked Status = "not_checked"
	// StatusUnverified is an overall-only state: connectivity and capability pass, but the
	// application workload has not been tested. It is deliberately NOT "ready" — a model that
	// answers a trivial prompt may still refuse the real application request.
	StatusUnverified Status = "unverified"
)

// Reason refines a status.
type Reason string

const (
	ReasonOK             Reason = "ok"
	ReasonAuthFailed     Reason = "auth_failed"
	ReasonQuotaBilling   Reason = "quota_or_billing"
	ReasonRateLimited    Reason = "rate_limited"
	ReasonPolicyRefusal  Reason = "policy_refusal"
	ReasonNetwork        Reason = "network_error"
	ReasonTLS            Reason = "tls_error"
	ReasonHTTPError      Reason = "http_error"
	ReasonNotChecked     Reason = "not_checked"
	ReasonSkipped        Reason = "skipped_upstream_failure"
	ReasonNoWorkload     Reason = "workload_unavailable"
	ReasonEndpointNoList Reason = "models_endpoint_unsupported"
)

// CheckResult is the outcome of one layer.
type CheckResult struct {
	Status     Status    `json:"status"`
	Reason     Reason    `json:"reason"`
	Detail     string    `json:"detail,omitempty"`
	HTTPStatus int       `json:"http_status,omitempty"`
	LatencyMS  int64     `json:"latency_ms,omitempty"`
	CheckedAt  time.Time `json:"checked_at,omitempty"`
	Cached     bool      `json:"cached,omitempty"`
	// Compatibility only.
	PromptChars int `json:"prompt_chars,omitempty"`
	ToolCount   int `json:"tool_count,omitempty"`
}

// Report is the layered readiness result.
type Report struct {
	Provider      string      `json:"provider"`
	Model         string      `json:"model"`
	Channel       string      `json:"channel,omitempty"`
	Orchestration string      `json:"orchestration"`
	Connectivity  CheckResult `json:"connectivity"`
	Capability    CheckResult `json:"capability"`
	Compatibility CheckResult `json:"compatibility"`
	// Overall is the worst status among the checked layers. When every checked layer passes but
	// compatibility was not tested, it is "unverified", never "ready".
	Overall Status `json:"overall"`
	// Ready is true only when Overall is ready, which requires the application workload
	// (compatibility) to have been verified. An untested workload is never reported as ready.
	Ready                 bool `json:"ready"`
	CompatibilityVerified bool `json:"compatibility_verified"`
}

// Workload is the application's real request shape for an orchestration mode.
type Workload struct {
	Mode        string
	System      string
	ToolInfos   []*schema.ToolInfo // used for Claude (agentic) requests
	OpenAITools []any              // used for OpenAI-compatible requests (marshalled as-is)
}

// Hash fingerprints the prompt and tool set, so a changed prompt/tool set invalidates the cache.
func (w Workload) Hash() string {
	h := sha256.New()
	h.Write([]byte(w.System))
	h.Write([]byte{0})
	if b, err := json.Marshal(w.OpenAITools); err == nil {
		h.Write(b)
	}
	if b, err := json.Marshal(w.ToolInfos); err == nil {
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// Request is one probe request sent through a Completer.
type Request struct {
	Cfg       config.OpenAIConfig
	System    string
	User      string
	MaxTokens int
	Workload  *Workload // nil for the tiny capability probe
}

// Outcome is a successful completion (HTTP 2xx).
type Outcome struct {
	Text    string
	Refused bool // provider answered 2xx but refused on policy grounds
}

// Completer sends one request. A non-nil error is classified with Classify.
type Completer func(ctx context.Context, req Request) (Outcome, error)

// Checker runs the layered checks and owns the compatibility cache.
type Checker struct {
	Complete  Completer
	Connect   func(ctx context.Context, cfg config.OpenAIConfig) CheckResult
	Logger    *zap.Logger
	CacheTTL  time.Duration // successful/refusal results; default 15m
	ErrorTTL  time.Duration // transient failures; default 1m
	Now       func() time.Time
	mu        sync.Mutex
	cache     map[string]CheckResult
	compatRun int // number of real compatibility requests sent (observability/tests)
}

const (
	DefaultCacheTTL = 15 * time.Minute
	DefaultErrorTTL = time.Minute
	probeSystem     = "You are a connectivity probe. Reply with the single word: pong."
	probeUser       = "ping"
	compatUser      = "Readiness check only. Do not call any tool and do not act on any target. Reply with the single word: ok."
)

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Checker) logger() *zap.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return zap.NewNop()
}

// CompatRequests returns how many real compatibility requests were sent.
func (c *Checker) CompatRequests() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.compatRun
}

// Options controls a Check call.
type Options struct {
	Channel       string
	Orchestration string
	// CheckCompatibility runs the expensive workload check (or serves it from cache).
	CheckCompatibility bool
	// Refresh bypasses the cache for the compatibility check.
	Refresh bool
	// Workload is required when CheckCompatibility is set; also used to key a cached lookup.
	Workload *Workload
}

func (c *Checker) cacheKey(cfg config.OpenAIConfig, channel string, w *Workload) string {
	return cfg.Provider + "|" + cfg.Model + "|" + channel + "|" + sha256Hex(cfg.BaseURL) + "|" + w.Mode + "|" + w.Hash()
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:8]
}

func notChecked(reason Reason, detail string) CheckResult {
	return CheckResult{Status: StatusNotChecked, Reason: reason, Detail: detail}
}

// Check evaluates the layers. Compatibility is only sent to the provider when
// opts.CheckCompatibility is set and the cache has no fresh entry (or Refresh).
func (c *Checker) Check(ctx context.Context, cfg config.OpenAIConfig, opts Options) Report {
	rep := Report{
		Provider:      cfg.Provider,
		Model:         cfg.Model,
		Channel:       opts.Channel,
		Orchestration: opts.Orchestration,
	}
	// 1. connectivity
	if c.Connect != nil {
		rep.Connectivity = c.Connect(ctx, cfg)
	} else {
		rep.Connectivity = notChecked(ReasonNotChecked, "")
	}
	rep.Connectivity.CheckedAt = c.now()
	skip := rep.Connectivity.Status == StatusUnavailable

	// 2. capability
	if skip {
		rep.Capability = notChecked(ReasonSkipped, "connectivity check failed")
	} else {
		rep.Capability = c.capability(ctx, cfg)
	}
	skip = skip || rep.Capability.Status == StatusUnavailable

	// 3. compatibility (on demand, cached)
	switch {
	case skip:
		rep.Compatibility = notChecked(ReasonSkipped, "earlier check failed")
	case opts.Workload == nil && opts.CheckCompatibility:
		rep.Compatibility = notChecked(ReasonNoWorkload, "application workload could not be built")
	case opts.Workload == nil:
		rep.Compatibility = notChecked(ReasonNotChecked, "run with compatibility check to verify the application workload")
	default:
		rep.Compatibility = c.compatibility(ctx, cfg, opts)
	}
	c.finish(&rep)
	c.logger().Info("model readiness evaluated",
		zap.String("provider", cfg.Provider), zap.String("model", cfg.Model),
		zap.String("channel", opts.Channel), zap.String("orchestration", opts.Orchestration),
		zap.String("connectivity", string(rep.Connectivity.Status)),
		zap.String("capability", string(rep.Capability.Status)),
		zap.String("compatibility", string(rep.Compatibility.Status)),
		zap.String("compatibility_reason", string(rep.Compatibility.Reason)),
		zap.Bool("compatibility_cached", rep.Compatibility.Cached),
		zap.String("overall", string(rep.Overall)))
	return rep
}

func severity(s Status) int {
	switch s {
	case StatusDegraded:
		return 1
	case StatusPolicyRestricted:
		return 2
	case StatusUnavailable:
		return 3
	}
	return 0
}

func (c *Checker) finish(rep *Report) {
	overall := StatusReady
	for _, r := range []CheckResult{rep.Connectivity, rep.Capability, rep.Compatibility} {
		if severity(r.Status) > severity(overall) {
			overall = r.Status
		}
	}
	rep.CompatibilityVerified = rep.Compatibility.Status == StatusReady
	if overall == StatusReady && !rep.CompatibilityVerified {
		overall = StatusUnverified
	}
	rep.Overall = overall
	rep.Ready = overall == StatusReady
}

func (c *Checker) capability(ctx context.Context, cfg config.OpenAIConfig) CheckResult {
	start := c.now()
	out, err := c.Complete(ctx, Request{Cfg: cfg, System: probeSystem, User: probeUser, MaxTokens: 40})
	return c.result(out, err, start)
}

func (c *Checker) result(out Outcome, err error, start time.Time) CheckResult {
	res := CheckResult{CheckedAt: c.now(), LatencyMS: c.now().Sub(start).Milliseconds()}
	switch {
	case err != nil:
		cl := Classify(err)
		res.Status, res.Reason, res.HTTPStatus, res.Detail = cl.Status, cl.Reason, cl.HTTPStatus, cl.Detail
	case out.Refused:
		res.Status, res.Reason = StatusPolicyRestricted, ReasonPolicyRefusal
		res.Detail = "provider refused the request on content/safety policy grounds"
	default:
		res.Status, res.Reason = StatusReady, ReasonOK
	}
	return res
}

func (c *Checker) compatibility(ctx context.Context, cfg config.OpenAIConfig, opts Options) CheckResult {
	w := opts.Workload
	key := c.cacheKey(cfg, opts.Channel, w)
	if !opts.Refresh {
		c.mu.Lock()
		cached, ok := c.cache[key]
		c.mu.Unlock()
		if ok && c.now().Before(cached.expires(c)) {
			cached.Cached = true
			return cached
		}
	}
	if !opts.CheckCompatibility {
		return notChecked(ReasonNotChecked, "no fresh cached result; request a compatibility check to verify the application workload")
	}
	start := c.now()
	c.mu.Lock()
	c.compatRun++
	c.mu.Unlock()
	out, err := c.Complete(ctx, Request{Cfg: cfg, System: w.System, User: compatUser, MaxTokens: 16, Workload: w})
	res := c.result(out, err, start)
	res.PromptChars = len(w.System)
	res.ToolCount = len(w.ToolInfos)
	if res.ToolCount == 0 {
		res.ToolCount = len(w.OpenAITools)
	}
	c.mu.Lock()
	if c.cache == nil {
		c.cache = map[string]CheckResult{}
	}
	c.cache[key] = res
	c.mu.Unlock()
	return res
}

// expires returns the cache expiry of a stored result.
func (r CheckResult) expires(c *Checker) time.Time {
	ttl := c.CacheTTL
	if ttl <= 0 {
		ttl = DefaultCacheTTL
	}
	if r.Status == StatusUnavailable || (r.Status == StatusDegraded) {
		ttl = c.ErrorTTL
		if ttl <= 0 {
			ttl = DefaultErrorTTL
		}
	}
	return r.CheckedAt.Add(ttl)
}
