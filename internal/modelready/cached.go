package modelready

import "veritysec/internal/config"

// CachedCompatibility returns the compatibility verdict for the workload only if a fresh
// entry is already cached. It never sends a request to the provider (no connectivity,
// capability or compatibility probe), so it is safe to call on a hot path such as an
// escalation decision. ok is false when there is no fresh cached verdict.
func (c *Checker) CachedCompatibility(cfg config.OpenAIConfig, channel string, w *Workload) (CheckResult, bool) {
	if c == nil || w == nil {
		return CheckResult{}, false
	}
	key := c.cacheKey(cfg, channel, w)
	c.mu.Lock()
	cached, ok := c.cache[key]
	c.mu.Unlock()
	if !ok || !c.now().Before(cached.expires(c)) {
		return CheckResult{}, false
	}
	cached.Cached = true
	return cached, true
}
