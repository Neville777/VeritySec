package handler

import (
	"context"
	"net/http"
	"strings"
	"time"

	"veritysec/internal/config"
	"veritysec/internal/modelready"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// ModelWorkloadBuilder assembles the application's real request shape (system prompt and
// tool schemas) for an orchestration mode. It is wired in app.go from the same builders the
// single-agent runner uses.
type ModelWorkloadBuilder func(ctx context.Context, orchestration string) (*modelready.Workload, error)

// SetModelWorkloadBuilder registers the builder used by the compatibility check.
func (h *ConfigHandler) SetModelWorkloadBuilder(b ModelWorkloadBuilder) {
	h.mu.Lock()
	h.workloadBuilder = b
	h.mu.Unlock()
}

// SetModelReadinessChecker overrides the checker (tests).
func (h *ConfigHandler) SetModelReadinessChecker(c *modelready.Checker) {
	h.mu.Lock()
	h.readiness = c
	h.mu.Unlock()
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// GetModelReadiness reports layered readiness (connectivity, capability, compatibility) for a
// saved AI channel. Query: channel_id (default channel when empty), orchestration (single),
// compat=1 runs the on-demand compatibility check (about 16K tokens, cached), refresh=1 bypasses
// the cache. Without compat=1 no application-sized request is sent; a fresh cached verdict is
// still shown, otherwise compatibility is reported as not_checked.
func (h *ConfigHandler) GetModelReadiness(c *gin.Context) {
	orchestration := strings.ToLower(strings.TrimSpace(c.DefaultQuery("orchestration", "single")))
	if orchestration != "single" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported orchestration; only \"single\" is verified"})
		return
	}
	channelID := strings.TrimSpace(c.Query("channel_id"))

	h.mu.Lock()
	if h.readiness == nil {
		h.readiness = modelready.NewProviderChecker(h.logger)
	}
	checker := h.readiness
	builder := h.workloadBuilder
	cfg, id, ok := h.config.ResolveAIChannel(channelID)
	h.mu.Unlock()
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "AI channel not found"})
		return
	}
	cfg.APIKey = config.ExpandEnv(cfg.APIKey)
	cfg.BaseURL = config.ExpandEnv(cfg.BaseURL)
	cfg.Model = config.ExpandEnv(cfg.Model)
	if strings.TrimSpace(cfg.APIKey) == "" || strings.TrimSpace(cfg.Model) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "the channel has no saved API key or model"})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Minute)
	defer cancel()
	opts := modelready.Options{
		Channel:            id,
		Orchestration:      orchestration,
		CheckCompatibility: truthy(c.Query("compat")),
		Refresh:            truthy(c.Query("refresh")),
	}
	if builder != nil {
		if w, err := builder(ctx, orchestration); err != nil {
			h.logger.Warn("model readiness workload build failed", zap.Error(err))
		} else {
			opts.Workload = w
		}
	}
	c.JSON(http.StatusOK, checker.Check(ctx, cfg, opts))
}

// CachedCompatibility implements ModelReadinessSource: the fresh cached compatibility verdict of a channel for the
// single-agent workload. It never contacts a provider; ok is false when nothing fresh is cached.
func (h *ConfigHandler) CachedCompatibility(ctx context.Context, channelID string) (modelready.CheckResult, bool) {
	h.mu.RLock()
	checker := h.readiness
	builder := h.workloadBuilder
	cfg, id, found := h.config.ResolveAIChannel(channelID)
	h.mu.RUnlock()
	if !found || checker == nil || builder == nil {
		return modelready.CheckResult{}, false
	}
	cfg.APIKey = config.ExpandEnv(cfg.APIKey)
	cfg.BaseURL = config.ExpandEnv(cfg.BaseURL)
	cfg.Model = config.ExpandEnv(cfg.Model)
	w, err := builder(ctx, "single")
	if err != nil || w == nil {
		return modelready.CheckResult{}, false
	}
	return checker.CachedCompatibility(cfg, id, w)
}
