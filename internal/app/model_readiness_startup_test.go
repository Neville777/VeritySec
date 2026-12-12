package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"veritysec/internal/config"
	"veritysec/internal/modelready"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func rep(overall modelready.Status, conn, capa modelready.CheckResult, compat modelready.CheckResult) modelready.Report {
	r := modelready.Report{Provider: "claude", Model: "m", Channel: "c", Connectivity: conn, Capability: capa, Compatibility: compat, Overall: overall}
	r.CompatibilityVerified = compat.Status == modelready.StatusReady
	r.Ready = overall == modelready.StatusReady
	return r
}

var (
	okRes  = modelready.CheckResult{Status: modelready.StatusReady, Reason: modelready.ReasonOK}
	notChk = modelready.CheckResult{Status: modelready.StatusNotChecked, Reason: modelready.ReasonNotChecked}
)

func TestSummarizeStartupReadiness(t *testing.T) {
	un := summarizeStartupReadiness(rep(modelready.StatusUnverified, okRes, okRes, notChk))
	if un.Level != startupLevelInfo || un.Message == "" || containsFold(un.Message, "model ready") {
		t.Fatalf("unverified must be info and not say ready: %+v", un)
	}
	if !containsFold(un.Message, "not verified") {
		t.Fatalf("unverified wording: %q", un.Message)
	}
	pr := summarizeStartupReadiness(rep(modelready.StatusPolicyRestricted, okRes, okRes, modelready.CheckResult{Status: modelready.StatusPolicyRestricted, Reason: modelready.ReasonPolicyRefusal}))
	if pr.Level != startupLevelWarn {
		t.Fatal("policy_restricted must warn")
	}
	ua := summarizeStartupReadiness(rep(modelready.StatusUnavailable, modelready.CheckResult{Status: modelready.StatusUnavailable, Reason: modelready.ReasonAuthFailed}, notChk, notChk))
	if ua.Level != startupLevelWarn || !containsFold(ua.Message, "auth_failed") {
		t.Fatalf("unavailable: %+v", ua)
	}
	ok := summarizeStartupReadiness(rep(modelready.StatusReady, okRes, okRes, okRes))
	if ok.Level != startupLevelInfo || !containsFold(ok.Message, "verified") {
		t.Fatalf("verified: %+v", ok)
	}
}

func containsFold(s, sub string) bool { return strings.Contains(s, sub) }

func TestStartupReadinessCheapOnlyNoCompatNonBlocking(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	var completes int32
	checker := &modelready.Checker{
		Connect: func(ctx context.Context, cfg config.OpenAIConfig) modelready.CheckResult { return okRes },
		Complete: func(ctx context.Context, req modelready.Request) (modelready.Outcome, error) {
			if req.Workload != nil || req.MaxTokens > 100 {
				t.Errorf("startup must not send the application workload: %+v", req.MaxTokens)
			}
			atomic.AddInt32(&completes, 1)
			return modelready.Outcome{Text: "pong"}, nil
		},
	}
	cfg := &config.Config{OpenAI: config.OpenAIConfig{Provider: "claude", BaseURL: srv.URL, APIKey: "secret-key-xyz", Model: "m"}}
	core, logs := observer.New(zap.DebugLevel)
	start := time.Now()
	startStartupModelReadinessWith(context.Background(), zap.New(core), checker, cfg)
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("startup launcher must not block")
	}
	deadline := time.Now().Add(3 * time.Second)
	for logs.Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if logs.Len() != 1 {
		t.Fatalf("want exactly one log line, got %d", logs.Len())
	}
	e := logs.All()[0]
	if e.Level != zap.InfoLevel || e.ContextMap()["overall"] != "unverified" || e.ContextMap()["compatibility_verified"] != false {
		t.Fatalf("unexpected entry: %v %v", e.Message, e.ContextMap())
	}
	for _, v := range e.ContextMap() {
		if s, ok := v.(string); ok && s == "secret-key-xyz" {
			t.Fatal("key leaked")
		}
	}
	if c := checker.CompatRequests(); c != 0 || atomic.LoadInt32(&completes) != 1 {
		t.Fatalf("compat=%d completes=%d", c, completes)
	}
}
