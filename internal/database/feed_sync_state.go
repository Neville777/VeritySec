package database

import (
	"strings"
	"time"
)

// FeedSyncState is the durable outcome of the most recent background feed sync.
type FeedSyncState struct {
	FeedName            string     `json:"feedName"`
	LastAttemptAt       time.Time  `json:"lastAttemptAt"`
	LastSuccessAt       *time.Time `json:"lastSuccessAt,omitempty"`
	LastError           string     `json:"lastError,omitempty"`
	ConsecutiveFailures int        `json:"consecutiveFailures"`
	LastRecordCount     int        `json:"lastRecordCount"`
}

// RecordFeedSync stores the outcome of one sync attempt. Failures keep the previous last_success_at.
func (db *DB) RecordFeedSync(feedName string, records int, syncErr error) error {
	now := time.Now().UTC()
	if syncErr == nil {
		_, err := db.Exec(`INSERT INTO feed_sync_state (feed_name, last_attempt_at, last_success_at, last_error, consecutive_failures, last_record_count)
			VALUES (?, ?, ?, '', 0, ?)
			ON CONFLICT(feed_name) DO UPDATE SET last_attempt_at=excluded.last_attempt_at,
				last_success_at=excluded.last_success_at, last_error='', consecutive_failures=0,
				last_record_count=excluded.last_record_count`, feedName, now, now, records)
		return err
	}
	msg := strings.TrimSpace(syncErr.Error())
	if len(msg) > 500 {
		msg = msg[:500]
	}
	_, err := db.Exec(`INSERT INTO feed_sync_state (feed_name, last_attempt_at, last_error, consecutive_failures)
		VALUES (?, ?, ?, 1)
		ON CONFLICT(feed_name) DO UPDATE SET last_attempt_at=excluded.last_attempt_at,
			last_error=excluded.last_error, consecutive_failures=feed_sync_state.consecutive_failures+1`,
		feedName, now, msg)
	return err
}

// ListFeedSyncState returns all recorded feed states ordered by name.
func (db *DB) ListFeedSyncState() ([]FeedSyncState, error) {
	rows, err := db.Query(`SELECT feed_name, last_attempt_at, last_success_at, last_error, consecutive_failures, last_record_count FROM feed_sync_state ORDER BY feed_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FeedSyncState
	for rows.Next() {
		var s FeedSyncState
		var ok *time.Time
		if err := rows.Scan(&s.FeedName, &s.LastAttemptAt, &ok, &s.LastError, &s.ConsecutiveFailures, &s.LastRecordCount); err != nil {
			return nil, err
		}
		s.LastSuccessAt = ok
		out = append(out, s)
	}
	return out, rows.Err()
}
