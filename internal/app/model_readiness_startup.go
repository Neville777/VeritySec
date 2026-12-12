package app

import (
	"context"
	"strings"
	"time"

	"veritysec/internal/config"
	"veritysec/internal/modelready"

	"go.uber.org/zap"
)

const startupReadinessTimeout = 20 * time.Second

// startupReadinessLog is the single structured line logged at boot.
type startupReadinessLog struct {
	Level   startupLevel
	Message string
	Fields  []zap.Field
}

// startupLevel avoids importing zapcore just for a tiny enum.
type startupLevel int

const (
	startupLevelInfo startupLevel = iota
	startupLevelWarn
)

// summarizeStartupReadiness turns a (cheap-layers-only) report into one honest log line. It
// never claims the model is "ready" unless the application workload was verified.
func summarizeStartupReadiness(rep modelready.Report) startupReadinessLog {
	fields := []zap.Field{
		zap.String("provider", rep.Provider),
		zap.String("model", rep.Model),
		zap.String("channel", rep.Channel),
		zap.String("connectivity", string(rep.Connectivity.Status)),
		zap.String("connectivity_reason", string(rep.Connectivity.Reason)),
		zap.String("capability", string(rep.Capability.Status)),
		zap.String("capability_reason", string(rep.Capability.Reason)),
		zap.String("compatibility", string(rep.Compatibility.Status)),
		zap.String("overall", string(rep.Overall)),
		zap.Bool("ready", rep.Ready),
		zap.Bool("compatibility_verified", rep.CompatibilityVerified),
	}
	switch {
	case rep.Ready && rep.CompatibilityVerified:
		return startupReadinessLog{startupLevelInfo, "model ready; application compatibility verified", fields}
	case rep.Overall == modelready.StatusUnverified:
		return startupReadinessLog{startupLevelInfo, "model reachable; application compatibility not verified (run GET /api/config/model-readiness?compat=1)", fields}
	case rep.Overall == modelready.StatusPolicyRestricted:
		return startupReadinessLog{startupLevelWarn, "model policy restricted: provider refused the application workload", fields}
	case rep.Overall == modelready.StatusUnavailable:
		return startupReadinessLog{startupLevelWarn, "model unavailable (" + firstFailingReason(rep) + "); application compatibility not verified", fields}
	default:
		return startupReadinessLog{startupLevelWarn, "model degraded; application compatibility not verified", fields}
	}
}

func firstFailingReason(rep modelready.Report) string {
	for _, r := range []modelready.CheckResult{rep.Connectivity, rep.Capability, rep.Compatibility} {
		if r.Status == modelready.StatusUnavailable || r.Status == modelready.StatusDegraded || r.Status == modelready.StatusPolicyRestricted {
			return string(r.Reason)
		}
	}
	return string(rep.Overall)
}

// runStartupModelReadiness checks the default channel with the cheap layers only (never the
// compatibility layer: no workload is passed) and logs one line. Failures are only logged.
func runStartupModelReadiness(ctx context.Context, log *zap.Logger, checker *modelready.Checker, cfg *config.Config) {
	if log == nil || checker == nil || cfg == nil {
		return
	}
	oa, id, ok := cfg.ResolveAIChannel("")
	oa.APIKey = config.ExpandEnv(oa.APIKey)
	oa.BaseURL = config.ExpandEnv(oa.BaseURL)
	oa.Model = config.ExpandEnv(oa.Model)
	if !ok || strings.TrimSpace(oa.APIKey) == "" || strings.TrimSpace(oa.Model) == "" {
		log.Info("model readiness not checked: default AI channel has no API key or model configured", zap.String("channel", id))
		return
	}
	ctx, cancel := context.WithTimeout(ctx, startupReadinessTimeout)
	defer cancel()
	rep := checker.Check(ctx, oa, modelready.Options{Channel: id, Orchestration: "single"})
	s := summarizeStartupReadiness(rep)
	if s.Level == startupLevelWarn {
		log.Warn(s.Message, s.Fields...)
		return
	}
	log.Info(s.Message, s.Fields...)
}

// startStartupModelReadiness runs the check in the background; it never blocks boot.
func startStartupModelReadiness(ctx context.Context, log *zap.Logger, cfg *config.Config) {
	startStartupModelReadinessWith(ctx, log, modelready.NewProviderChecker(log), cfg)
}

func startStartupModelReadinessWith(ctx context.Context, log *zap.Logger, checker *modelready.Checker, cfg *config.Config) {
	go func() {
		defer func() { _ = recover() }()
		runStartupModelReadiness(ctx, log, checker, cfg)
	}()
}
