package knowledge

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"go.uber.org/zap"
)

const (
	retryBackoffBase     = 5 * time.Minute
	retryBackoffMax      = 24 * time.Hour
	maxConsecutiveFailed = 5
)

// retryBackoff returns the wait before the next attempt after `attempts` failures:
// 5m, 10m, 20m, 40m, 80m, ... capped at 24h.
func retryBackoff(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	d := retryBackoffBase
	for i := 1; i < attempts; i++ {
		d *= 2
		if d >= retryBackoffMax {
			return retryBackoffMax
		}
	}
	return d
}

// embeddingPreflight reports a configuration problem that would make every embedding call fail.
func embeddingPreflight(baseURL, apiKey string) error {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" || strings.TrimSpace(apiKey) != "" {
		return nil
	}
	if isLocalEndpoint(baseURL) {
		return nil
	}
	return fmt.Errorf("embedding base_url %q is set but api_key is empty", baseURL)
}

func isLocalEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || host == "host.docker.internal" || strings.HasSuffix(host, ".local") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate()
	}
	return false
}

// dueMissingItems returns the unindexed items not currently in backoff, plus the number deferred.
func (idx *Indexer) dueMissingItems(ctx context.Context, now time.Time) (due []string, deferred int, err error) {
	rows, err := idx.db.QueryContext(ctx, `
		SELECT i.id, f.next_retry_at
		FROM knowledge_base_items i
		LEFT JOIN knowledge_embeddings e ON e.item_id = i.id
		LEFT JOIN knowledge_index_failures f ON f.item_id = i.id
		WHERE e.item_id IS NULL
		ORDER BY i.updated_at ASC, i.id ASC`)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to query unindexed knowledge items: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var next *time.Time
		if err := rows.Scan(&id, &next); err != nil {
			return nil, 0, fmt.Errorf("failed to scan unindexed knowledge item: %w", err)
		}
		if next != nil && next.After(now) {
			deferred++
			continue
		}
		due = append(due, id)
	}
	return due, deferred, rows.Err()
}

func (idx *Indexer) recordItemFailure(itemID, msg string, now time.Time) {
	if len(msg) > 500 {
		msg = msg[:500]
	}
	var attempts int
	_ = idx.db.QueryRow(`SELECT attempts FROM knowledge_index_failures WHERE item_id = ?`, itemID).Scan(&attempts)
	attempts++
	_, err := idx.db.Exec(`INSERT INTO knowledge_index_failures (item_id, attempts, last_error, last_attempt_at, next_retry_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(item_id) DO UPDATE SET attempts=excluded.attempts, last_error=excluded.last_error,
			last_attempt_at=excluded.last_attempt_at, next_retry_at=excluded.next_retry_at`,
		itemID, attempts, msg, now.UTC(), now.UTC().Add(retryBackoff(attempts)))
	if err != nil && idx.logger != nil {
		idx.logger.Debug("failed to persist knowledge index failure state", zap.String("itemId", itemID), zap.Error(err))
	}
}

func (idx *Indexer) clearItemFailure(itemID string) {
	_, _ = idx.db.Exec(`DELETE FROM knowledge_index_failures WHERE item_id = ?`, itemID)
}

func (idx *Indexer) indexOne(ctx context.Context, itemID string) error {
	if idx.indexItemFn != nil {
		return idx.indexItemFn(ctx, itemID)
	}
	return idx.IndexItem(ctx, itemID)
}

// runIndexMissingBackoff indexes missing items, honoring persisted per-item backoff when honorBackoff is set.
// Failures never return an error: they are recorded durably and summarised in a single WARN.
func (idx *Indexer) runIndexMissingBackoff(ctx context.Context, honorBackoff bool) error {
	idx.resetLastError()

	if idx.embedder != nil && idx.embedder.config != nil {
		if perr := embeddingPreflight(idx.embedder.config.Embedding.BaseURL, idx.embedder.config.Embedding.APIKey); perr != nil {
			msg := "knowledge indexing skipped: " + perr.Error()
			idx.mu.Lock()
			idx.lastError, idx.lastErrorTime = msg, time.Now()
			idx.mu.Unlock()
			idx.logger.Warn(msg)
			return nil
		}
	}

	now := time.Now()
	if !honorBackoff {
		now = time.Now().AddDate(100, 0, 0) // every retry time is "due"
	}
	ids, deferred, err := idx.dueMissingItems(ctx, now)
	if err != nil {
		return err
	}
	idx.setIndexRunTotal(len(ids))
	if len(ids) == 0 {
		if deferred > 0 {
			idx.logger.Info("knowledge indexing: all missing items are waiting for retry backoff", zap.Int("deferred", deferred))
		}
		return nil
	}
	idx.logger.Info("starting to fill in missing indexes", zap.Int("totalItems", len(ids)), zap.Int("deferred", deferred))

	succeeded, failed, skipped, consecutive := 0, 0, 0, 0
	var firstErr string
	for i, id := range ids {
		if ctx.Err() != nil {
			break
		}
		if err := idx.indexOne(ctx, id); err != nil {
			failed++
			consecutive++
			if firstErr == "" {
				firstErr = err.Error()
			}
			idx.recordItemFailure(id, err.Error(), time.Now())
			if consecutive >= maxConsecutiveFailed {
				// Systemic failure: back off the untouched remainder without making doomed calls.
				for _, rest := range ids[i+1:] {
					idx.recordItemFailure(rest, "skipped after systemic failure: "+firstErr, time.Now())
					skipped++
				}
				break
			}
		} else {
			succeeded++
			consecutive = 0
			idx.clearItemFailure(id)
		}
		idx.rebuildMu.Lock()
		idx.rebuildCurrent = i + 1
		idx.rebuildFailed = failed
		idx.rebuildMu.Unlock()
	}

	if failed > 0 {
		msg := fmt.Sprintf("knowledge indexing: %d indexed, %d failed, %d deferred to backoff, %d backed off without attempt; first error: %s",
			succeeded, failed, deferred, skipped, firstErr)
		idx.mu.Lock()
		idx.lastError, idx.lastErrorTime = msg, time.Now()
		idx.mu.Unlock()
		idx.logger.Warn("knowledge indexing finished with failures",
			zap.Int("indexed", succeeded), zap.Int("failed", failed), zap.Int("deferred", deferred),
			zap.Int("backedOffUnattempted", skipped), zap.String("firstError", firstErr),
			zap.String("nextRetryIn", retryBackoff(1).String()+" (exponential, max 24h)"))
		return nil
	}
	idx.logger.Info("index build completed", zap.Int("indexed", succeeded), zap.Int("deferred", deferred))
	return nil
}
