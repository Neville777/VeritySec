package adaptive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"veritysec/internal/config"

	"go.uber.org/zap"
)

func TestProviderCompleterRetriesOn429(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "k", BaseURL: srv.URL, Model: "m"}
	c := NewProviderCompleter(cfg, zap.NewNop())
	got, err := c.Complete(context.Background(), "sys", "user")
	if err != nil {
		t.Fatalf("expected success after retries, got error: %v", err)
	}
	if got != "ok" {
		t.Fatalf("got %q, want %q", got, "ok")
	}
	if attempts != 3 {
		t.Fatalf("expected 3 attempts (2 failures + 1 success), got %d", attempts)
	}
}

func TestProviderCompleterRetriesOn503(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"recovered"}}]}`))
	}))
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "k", BaseURL: srv.URL, Model: "m"}
	c := NewProviderCompleter(cfg, zap.NewNop())
	got, err := c.Complete(context.Background(), "sys", "user")
	if err != nil {
		t.Fatalf("expected success after 503 retry, got: %v", err)
	}
	if got != "recovered" {
		t.Fatalf("got %q", got)
	}
}

func TestProviderCompleterFailsAfterMaxAttempts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "k", BaseURL: srv.URL, Model: "m"}
	c := NewProviderCompleter(cfg, zap.NewNop())
	_, err := c.Complete(context.Background(), "sys", "user")
	if err == nil {
		t.Fatal("expected error after all attempts exhausted")
	}
	if !strings.Contains(err.Error(), "all 3 attempts failed") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestProviderCompleterDoesNotRetryOn400(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad request"}`))
	}))
	defer srv.Close()
	cfg := &config.OpenAIConfig{APIKey: "k", BaseURL: srv.URL, Model: "m"}
	c := NewProviderCompleter(cfg, zap.NewNop())
	_, err := c.Complete(context.Background(), "sys", "user")
	if err == nil {
		t.Fatal("expected error on 400")
	}
	// Must not retry — 400 is a client error, not transient.
	if attempts != 1 {
		t.Fatalf("expected 1 attempt for 400, got %d", attempts)
	}
}
