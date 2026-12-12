package modelready

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"veritysec/internal/config"

	"github.com/cloudwego/eino/schema"
)

// fakeAnthropic emulates Anthropic /v1/models and /v1/messages. Requests carrying tools
// are the "application workload"; the fake refuses those when refuseTools is set.
type fakeAnthropic struct {
	refuseTools bool
	failStatus  int // applied to every request when non-zero
	failBody    string
	messages    atomic.Int32
	toolReqs    atomic.Int32
}

func (f *fakeAnthropic) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if f.failStatus != 0 {
		w.WriteHeader(f.failStatus)
		_, _ = io.WriteString(w, f.failBody)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/models") {
		_, _ = io.WriteString(w, `{"data":[]}`)
		return
	}
	body, _ := io.ReadAll(r.Body)
	f.messages.Add(1)
	hasTools := strings.Contains(string(body), `"tools"`)
	if hasTools {
		f.toolReqs.Add(1)
	}
	if hasTools && f.refuseTools {
		_, _ = io.WriteString(w, `{"id":"m","type":"message","role":"assistant","model":"x","content":[],"stop_reason":"refusal","usage":{"input_tokens":16000,"output_tokens":0}}`)
		return
	}
	_, _ = io.WriteString(w, `{"id":"m","type":"message","role":"assistant","model":"x","content":[{"type":"text","text":"pong"}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":1}}`)
}

func claudeCfg(url string) config.OpenAIConfig {
	return config.OpenAIConfig{Provider: "claude", BaseURL: url, APIKey: "sk-test-secret", Model: "claude-test"}
}

func testWorkload() *Workload {
	return &Workload{
		Mode:   "single",
		System: strings.Repeat("pentest system prompt ", 20),
		ToolInfos: []*schema.ToolInfo{{
			Name: "nmap_scan", Desc: "scan",
			ParamsOneOf: schema.NewParamsOneOfByParams(map[string]*schema.ParameterInfo{
				"target": {Type: schema.String, Desc: "t", Required: true},
			}),
		}},
	}
}

func newChecker() *Checker {
	c := NewProviderChecker(nil)
	return c
}

func TestProbeOKCompatRefusalIsPolicyRestricted(t *testing.T) {
	f := &fakeAnthropic{refuseTools: true}
	srv := httptest.NewServer(f)
	defer srv.Close()
	rep := newChecker().Check(context.Background(), claudeCfg(srv.URL), Options{Orchestration: "single", CheckCompatibility: true, Workload: testWorkload()})
	if rep.Connectivity.Status != StatusReady || rep.Capability.Status != StatusReady {
		t.Fatalf("connectivity/capability should be ready: %+v %+v", rep.Connectivity, rep.Capability)
	}
	if rep.Compatibility.Status != StatusPolicyRestricted || rep.Compatibility.Reason != ReasonPolicyRefusal {
		t.Fatalf("compat = %+v", rep.Compatibility)
	}
	if rep.Overall != StatusPolicyRestricted || rep.Ready || rep.CompatibilityVerified {
		t.Fatalf("overall = %+v", rep)
	}
}

func TestAllOKIsReadyAndVerified(t *testing.T) {
	f := &fakeAnthropic{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	rep := newChecker().Check(context.Background(), claudeCfg(srv.URL), Options{CheckCompatibility: true, Workload: testWorkload()})
	if rep.Overall != StatusReady || !rep.Ready || !rep.CompatibilityVerified {
		t.Fatalf("report = %+v", rep)
	}
	if f.toolReqs.Load() != 1 {
		t.Fatalf("expected exactly one tool-bearing request, got %d", f.toolReqs.Load())
	}
}

func TestFailureClassification(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   Status
		reason Reason
	}{
		{"402", 402, `{"type":"error","error":{"type":"billing_error","message":"Your credit balance is too low"}}`, StatusUnavailable, ReasonQuotaBilling},
		{"401", 401, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`, StatusUnavailable, ReasonAuthFailed},
		{"429", 429, `{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}`, StatusDegraded, ReasonRateLimited},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(&fakeAnthropic{failStatus: tc.status, failBody: tc.body})
			defer srv.Close()
			c := newChecker()
			// connectivity layer
			conn := c.Connect(context.Background(), claudeCfg(srv.URL))
			// capability layer on its own (429 on models would otherwise only degrade)
			cap := c.capability(context.Background(), claudeCfg(srv.URL))
			if cap.Status != tc.want || cap.Reason != tc.reason || cap.HTTPStatus != tc.status {
				t.Fatalf("capability = %+v", cap)
			}
			if conn.Status != tc.want || conn.Reason != tc.reason {
				t.Fatalf("connectivity = %+v", conn)
			}
			if strings.Contains(cap.Detail+conn.Detail, "sk-test-secret") {
				t.Fatal("secret leaked into detail")
			}
		})
	}
}

func TestConnectivityFailureSkipsLaterLayers(t *testing.T) {
	srv := httptest.NewServer(&fakeAnthropic{failStatus: 401, failBody: `{"error":{"message":"invalid x-api-key"}}`})
	defer srv.Close()
	rep := newChecker().Check(context.Background(), claudeCfg(srv.URL), Options{CheckCompatibility: true, Workload: testWorkload()})
	if rep.Overall != StatusUnavailable || rep.Ready {
		t.Fatalf("overall = %+v", rep)
	}
	if rep.Capability.Status != StatusNotChecked || rep.Compatibility.Status != StatusNotChecked {
		t.Fatalf("later layers should be skipped: %+v", rep)
	}
}

func TestOpenAICompatibleClassification(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/models") {
			w.WriteHeader(404)
			return
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), `"tools"`) {
			_, _ = io.WriteString(w, `{"id":"1","choices":[{"finish_reason":"content_filter","message":{"content":""}}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"1","choices":[{"finish_reason":"stop","message":{"content":"pong"}}]}`)
	}))
	defer srv.Close()
	w := testWorkload()
	w.OpenAITools = []any{map[string]any{"type": "function", "function": map[string]any{"name": "nmap_scan"}}}
	rep := newChecker().Check(context.Background(), config.OpenAIConfig{Provider: "openai", BaseURL: srv.URL, APIKey: "k", Model: "m"}, Options{CheckCompatibility: true, Workload: w})
	if rep.Connectivity.Status != StatusReady || rep.Capability.Status != StatusReady {
		t.Fatalf("%+v", rep)
	}
	if rep.Compatibility.Status != StatusPolicyRestricted {
		t.Fatalf("compat = %+v", rep.Compatibility)
	}
}

func TestClassifyTable(t *testing.T) {
	cases := []struct {
		err    string
		status Status
		reason Reason
	}{
		{`POST "x": 402 Payment Required {"error":"insufficient credits"}`, StatusUnavailable, ReasonQuotaBilling},
		{`openai api error: status=429 body=rate limit`, StatusDegraded, ReasonRateLimited},
		{`openai api error: status=429 body=insufficient_quota`, StatusUnavailable, ReasonQuotaBilling},
		{`openai api error: status=403 body=forbidden`, StatusUnavailable, ReasonAuthFailed},
		{`openai api error: status=400 body=content_policy_violation`, StatusPolicyRestricted, ReasonPolicyRefusal},
		{`Get "x": x509: certificate signed by unknown authority`, StatusUnavailable, ReasonTLS},
		{`dial tcp: connection refused`, StatusUnavailable, ReasonNetwork},
		{`openai api error: status=503 body=down`, StatusUnavailable, ReasonHTTPError},
	}
	for _, tc := range cases {
		got := Classify(stringErr(tc.err))
		if got.Status != tc.status || got.Reason != tc.reason {
			t.Errorf("%q => %+v", tc.err, got)
		}
	}
}

type stringErr string

func (e stringErr) Error() string { return string(e) }

func TestOnDemandOnlyNoAutomaticCompat(t *testing.T) {
	f := &fakeAnthropic{refuseTools: true}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := newChecker()
	rep := c.Check(context.Background(), claudeCfg(srv.URL), Options{Workload: testWorkload()}) // CheckCompatibility=false
	if f.toolReqs.Load() != 0 || c.CompatRequests() != 0 {
		t.Fatal("compatibility request sent without being requested")
	}
	if rep.Compatibility.Status != StatusNotChecked || rep.CompatibilityVerified {
		t.Fatalf("compat = %+v", rep.Compatibility)
	}
	// An untested application workload must never be reported as ready.
	if rep.Overall != StatusUnverified || rep.Ready {
		t.Fatalf("overall must be unverified (not ready) with not_checked compat: %+v", rep)
	}
}

func TestCompatCacheHitExpiryRefresh(t *testing.T) {
	f := &fakeAnthropic{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	now := time.Unix(1_700_000_000, 0)
	c := newChecker()
	c.Now = func() time.Time { return now }
	c.CacheTTL = 10 * time.Minute
	cfg := claudeCfg(srv.URL)
	opts := Options{Channel: "c1", CheckCompatibility: true, Workload: testWorkload()}

	c.Check(context.Background(), cfg, opts)
	if c.CompatRequests() != 1 {
		t.Fatalf("first run should call provider once, got %d", c.CompatRequests())
	}
	rep := c.Check(context.Background(), cfg, opts)
	if c.CompatRequests() != 1 || !rep.Compatibility.Cached || rep.Compatibility.Status != StatusReady {
		t.Fatalf("expected cache hit: %+v (n=%d)", rep.Compatibility, c.CompatRequests())
	}
	// a read without the on-demand flag still surfaces the cached verdict
	opts2 := opts
	opts2.CheckCompatibility = false
	if r := c.Check(context.Background(), cfg, opts2); !r.Compatibility.Cached || !r.CompatibilityVerified {
		t.Fatalf("cached verdict not surfaced: %+v", r.Compatibility)
	}
	// refresh bypasses
	opts3 := opts
	opts3.Refresh = true
	c.Check(context.Background(), cfg, opts3)
	if c.CompatRequests() != 2 {
		t.Fatalf("refresh should re-call, got %d", c.CompatRequests())
	}
	// changed prompt invalidates
	w := testWorkload()
	w.System += " changed"
	opts4 := opts
	opts4.Workload = w
	c.Check(context.Background(), cfg, opts4)
	if c.CompatRequests() != 3 {
		t.Fatalf("changed prompt should miss cache, got %d", c.CompatRequests())
	}
	// expiry
	now = now.Add(11 * time.Minute)
	r := c.Check(context.Background(), cfg, opts2)
	if r.Compatibility.Status != StatusNotChecked {
		t.Fatalf("expired entry must not be served: %+v", r.Compatibility)
	}
	c.Check(context.Background(), cfg, opts)
	if c.CompatRequests() != 4 {
		t.Fatalf("expired entry should be re-fetched, got %d", c.CompatRequests())
	}
}
