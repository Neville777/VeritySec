package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"veritysec/internal/config"
	"veritysec/internal/modelready"

	"github.com/cloudwego/eino/schema"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestGetModelReadinessOnDemandAndRefusal(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var toolReqs atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/models") {
			_, _ = io.WriteString(w, `{"data":[]}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), `"tools"`) {
			toolReqs.Add(1)
			_, _ = io.WriteString(w, `{"id":"m","type":"message","role":"assistant","model":"x","content":[],"stop_reason":"refusal","usage":{"input_tokens":1,"output_tokens":0}}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"m","type":"message","role":"assistant","model":"x","content":[{"type":"text","text":"pong"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
	}))
	defer srv.Close()

	h := &ConfigHandler{
		config: &config.Config{OpenAI: config.OpenAIConfig{Provider: "claude", BaseURL: srv.URL, APIKey: "sk-secret", Model: "claude-test"}},
		logger: zap.NewNop(),
	}
	h.SetModelWorkloadBuilder(func(ctx context.Context, mode string) (*modelready.Workload, error) {
		return &modelready.Workload{Mode: mode, System: "sys", ToolInfos: []*schema.ToolInfo{{Name: "nmap_scan", Desc: "scan"}}}, nil
	})
	get := func(q string) map[string]any {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/config/model-readiness"+q, nil)
		h.GetModelReadiness(c)
		if w.Code != http.StatusOK {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "sk-secret") {
			t.Fatal("secret in response")
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	// no compat param: never sends the workload, reports not_checked, and is NOT ready
	r := get("")
	if r["overall"] != "unverified" || r["ready"] != false || r["compatibility_verified"] != false || r["compatibility"].(map[string]any)["status"] != "not_checked" {
		t.Fatalf("unexpected default report: %v", r)
	}
	if toolReqs.Load() != 0 {
		t.Fatal("compat request sent without compat=1")
	}
	// on demand: refused workload is policy_restricted, not unavailable
	r = get("?compat=1")
	if r["overall"] != "policy_restricted" || r["ready"] != false {
		t.Fatalf("unexpected compat report: %v", r)
	}
	// cached afterwards
	get("?compat=1")
	if toolReqs.Load() != 1 {
		t.Fatalf("cache not used: %d tool requests", toolReqs.Load())
	}
	get("?compat=1&refresh=1")
	if toolReqs.Load() != 2 {
		t.Fatalf("refresh ignored: %d", toolReqs.Load())
	}
}
