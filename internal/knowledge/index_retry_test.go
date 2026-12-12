package knowledge

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"veritysec/internal/database"

	"go.uber.org/zap"
)

func newRetryTestIndexer(t *testing.T, items int) *Indexer {
	t.Helper()
	kdb, err := database.NewKnowledgeDB(filepath.Join(t.TempDir(), "k.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kdb.Close() })
	for i := 0; i < items; i++ {
		_, err := kdb.Exec(`INSERT INTO knowledge_base_items (id, category, title, file_path, content, created_at, updated_at) VALUES (?, 'c', 't', 'p', 'x', datetime('now'), datetime('now'))`,
			string(rune('a'+i)))
		if err != nil {
			t.Fatal(err)
		}
	}
	return &Indexer{db: kdb.DB, logger: zap.NewNop()}
}

func TestRetryBackoffSchedule(t *testing.T) {
	want := []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, 80 * time.Minute}
	for i, w := range want {
		if got := retryBackoff(i + 1); got != w {
			t.Fatalf("attempt %d: got %v want %v", i+1, got, w)
		}
	}
	if got := retryBackoff(50); got != 24*time.Hour {
		t.Fatalf("cap: got %v", got)
	}
}

func TestIndexMissingBackoffAcrossStartups(t *testing.T) {
	idx := newRetryTestIndexer(t, 8)
	calls := 0
	failing := true
	idx.indexItemFn = func(ctx context.Context, id string) error {
		calls++
		if failing {
			return errors.New("embed batch 0-10: status code: 404")
		}
		_, err := idx.db.Exec(`INSERT INTO knowledge_embeddings (id, item_id, chunk_index, chunk_text, embedding, created_at) VALUES (?, ?, 0, 'x', '[]', datetime('now'))`, "e"+id, id)
		return err
	}
	ctx := context.Background()

	// Startup 1: 5 doomed calls, then the remaining 3 are backed off unattempted; no error returned.
	if err := idx.IndexMissing(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != maxConsecutiveFailed {
		t.Fatalf("calls = %d, want %d", calls, maxConsecutiveFailed)
	}
	var n int
	if err := idx.db.QueryRow(`SELECT count(*) FROM knowledge_index_failures WHERE attempts = 1`).Scan(&n); err != nil || n != 8 {
		t.Fatalf("failure rows = %d err=%v, want 8", n, err)
	}
	var next time.Time
	var last time.Time
	if err := idx.db.QueryRow(`SELECT next_retry_at, last_attempt_at FROM knowledge_index_failures WHERE item_id='a'`).Scan(&next, &last); err != nil {
		t.Fatal(err)
	}
	if d := next.Sub(last); d < 5*time.Minute-time.Second || d > 5*time.Minute+time.Second {
		t.Fatalf("first backoff = %v, want 5m", d)
	}

	// Startup 2 (before next_retry_at): nothing is retried.
	calls = 0
	if err := idx.IndexMissing(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("retried %d items before next_retry_at", calls)
	}

	// Explicit user run ignores backoff.
	calls = 0
	if err := idx.RunIndexMissing(ctx); err != nil {
		t.Fatal(err)
	}
	if calls == 0 {
		t.Fatal("explicit run should retry")
	}
	var attempts int
	_ = idx.db.QueryRow(`SELECT attempts FROM knowledge_index_failures WHERE item_id='a'`).Scan(&attempts)
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2", attempts)
	}

	// Time passes (retry due) and the endpoint recovers: items succeed and failure rows clear.
	if _, err := idx.db.Exec(`UPDATE knowledge_index_failures SET next_retry_at = datetime('now','-1 minute')`); err != nil {
		t.Fatal(err)
	}
	failing = false
	calls = 0
	if err := idx.IndexMissing(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 8 {
		t.Fatalf("calls = %d, want 8", calls)
	}
	if err := idx.db.QueryRow(`SELECT count(*) FROM knowledge_index_failures`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("failure rows after success = %d err=%v", n, err)
	}
}

func TestEmbeddingPreflight(t *testing.T) {
	cases := []struct {
		url, key string
		wantErr  bool
	}{
		{"https://api.example.com/v1", "", true},
		{"https://api.example.com/v1", "k", false},
		{"http://localhost:11434/v1", "", false},
		{"http://127.0.0.1:8080/v1", "", false},
		{"http://10.0.0.5/v1", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		if err := embeddingPreflight(c.url, c.key); (err != nil) != c.wantErr {
			t.Errorf("preflight(%q,%q) err=%v wantErr=%v", c.url, c.key, err, c.wantErr)
		}
	}
}
