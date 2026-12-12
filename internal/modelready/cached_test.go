package modelready

import (
	"context"
	"net/http/httptest"
	"testing"
)

func TestCachedCompatibilityNeverCallsProvider(t *testing.T) {
	f := &fakeAnthropic{refuseTools: true}
	srv := httptest.NewServer(f)
	defer srv.Close()
	cfg := claudeCfg(srv.URL)
	c := NewProviderChecker(nil)
	w := testWorkload()

	if _, ok := c.CachedCompatibility(cfg, "ch", w); ok {
		t.Fatal("empty cache must report no verdict")
	}
	if f.messages.Load() != 0 {
		t.Fatal("lookup sent a request")
	}
	c.Check(context.Background(), cfg, Options{Channel: "ch", Orchestration: "single", CheckCompatibility: true, Workload: w})
	before := f.messages.Load()
	res, ok := c.CachedCompatibility(cfg, "ch", w)
	if !ok || res.Status != StatusPolicyRestricted || !res.Cached {
		t.Fatalf("cached verdict = %+v %v", res, ok)
	}
	if _, ok := c.CachedCompatibility(cfg, "other-channel", w); ok {
		t.Fatal("verdict must be keyed by channel")
	}
	if f.messages.Load() != before {
		t.Fatal("lookup sent a request")
	}
}
