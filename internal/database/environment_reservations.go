package database

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// EnvironmentConcurrencyExceeded is returned when every concurrency slot the
// environment owns is already reserved.
var EnvironmentConcurrencyExceeded = errors.New("environment concurrency limit reached")

// EnvironmentBudgetExhausted is returned when the environment's shared token
// pool has no unreserved tokens left.
var EnvironmentBudgetExhausted = errors.New("environment token pool exhausted")

const (
	environmentReservationActive    = "active"
	environmentReservationCommitted = "committed"
	environmentReservationReleased  = "released"
	environmentReservationExpired   = "expired"

	environmentReservationConcurrency = "concurrency"
	environmentReservationTokens      = "tokens"

	// A reservation that is never released (crash, killed process) is reclaimed
	// after this window instead of blocking the environment forever.
	environmentReservationTTL = 2 * time.Hour
)

// EnvironmentBudgetSnapshot describes the shared token pool.
type EnvironmentBudgetSnapshot struct {
	Total    int `json:"total"`
	Used     int `json:"used"`
	Reserved int `json:"reserved"`
}

// Available returns the tokens that can still be reserved.
func (s EnvironmentBudgetSnapshot) Available() int {
	left := s.Total - s.Used - s.Reserved
	if left < 0 {
		return 0
	}
	return left
}

func (db *DB) purgeExpiredReservationsLocked(now time.Time) {
	_, _ = db.Exec(`UPDATE environment_reservations SET status=? WHERE status=? AND expires_at < ?`,
		environmentReservationExpired, environmentReservationActive, formatSQLiteUTC(now))
}

// ReserveEnvironmentConcurrency atomically claims one execution slot. max<=0
// means unlimited and records no row. The claim is a single INSERT ... SELECT so
// two application instances cannot both observe a free slot and overbook it.
func (db *DB) ReserveEnvironmentConcurrency(environmentID, conversationID, executionID string, max int) error {
	if max <= 0 {
		return nil
	}
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return errors.New("environment_id is required")
	}
	now := time.Now().UTC()
	nowSQL := formatSQLiteUTC(now)
	db.reservationMu.Lock()
	defer db.reservationMu.Unlock()
	db.purgeExpiredReservationsLocked(now)
	id := uuid.NewString()
	_, err := db.Exec(`INSERT INTO environment_reservations (id, environment_id, conversation_id, execution_id, kind, amount, status, created_at, expires_at)
		SELECT ?, ?, ?, ?, ?, 1, ?, ?, ?
		WHERE (
			(SELECT COUNT(*) FROM environment_reservations r WHERE r.environment_id=? AND r.kind=? AND r.status=? AND r.expires_at >= ?)
			+ (SELECT COUNT(*) FROM tool_executions te WHERE te.environment_id=? AND te.status='running'
			   AND NOT EXISTS (SELECT 1 FROM environment_reservations x WHERE x.execution_id=te.id AND x.status=? AND x.expires_at >= ?))
		) < ?`,
		id, environmentID, strings.TrimSpace(conversationID), strings.TrimSpace(executionID),
		environmentReservationConcurrency, environmentReservationActive, nowSQL, formatSQLiteUTC(now.Add(environmentReservationTTL)),
		environmentID, environmentReservationConcurrency, environmentReservationActive, nowSQL,
		environmentID, environmentReservationActive, nowSQL,
		max)
	if err != nil {
		return err
	}
	var exists int
	if err := db.QueryRow(`SELECT COUNT(*) FROM environment_reservations WHERE id=?`, id).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return EnvironmentConcurrencyExceeded
	}
	return nil
}

// ReleaseEnvironmentReservationsForExecution releases slots claimed by an
// execution, whether it completed, failed or was cancelled.
func (db *DB) ReleaseEnvironmentReservationsForExecution(executionID string) {
	executionID = strings.TrimSpace(executionID)
	if executionID == "" {
		return
	}
	db.reservationMu.Lock()
	defer db.reservationMu.Unlock()
	_, _ = db.Exec(`UPDATE environment_reservations SET status=? WHERE execution_id=? AND status=?`,
		environmentReservationReleased, executionID, environmentReservationActive)
}

// EnvironmentBudget returns the pool totals for an environment.
func (db *DB) EnvironmentBudget(environmentID string) EnvironmentBudgetSnapshot {
	var out EnvironmentBudgetSnapshot
	_ = db.QueryRow(`SELECT COALESCE(budget_tokens_total,0), COALESCE(budget_used,0) FROM environment_policies WHERE environment_id=?`,
		strings.TrimSpace(environmentID)).Scan(&out.Total, &out.Used)
	if err := db.QueryRow(`SELECT COALESCE(SUM(amount),0) FROM environment_reservations WHERE environment_id=? AND kind=? AND status=?`,
		strings.TrimSpace(environmentID), environmentReservationTokens, environmentReservationActive).Scan(&out.Reserved); err != nil {
		out.Reserved = 0
	}
	return out
}

// ReserveEnvironmentTokens atomically reserves up to requested tokens from the
// shared pool and returns the granted amount (which may be smaller). The grant
// is computed inside one INSERT ... SELECT so concurrent instances cannot both
// spend the same remaining pool.
func (db *DB) ReserveEnvironmentTokens(environmentID, conversationID, runKey string, requested int) (string, int, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" || requested <= 0 {
		return "", 0, nil
	}
	now := time.Now().UTC()
	nowSQL := formatSQLiteUTC(now)
	db.reservationMu.Lock()
	defer db.reservationMu.Unlock()
	db.purgeExpiredReservationsLocked(now)
	id := uuid.NewString()
	_, err := db.Exec(`INSERT INTO environment_reservations (id, environment_id, conversation_id, run_key, kind, amount, status, created_at, expires_at)
		SELECT ?, ?, ?, ?, ?, MIN(?, p.budget_tokens_total - p.budget_used -
			COALESCE((SELECT SUM(r.amount) FROM environment_reservations r
				WHERE r.environment_id=p.environment_id AND r.kind=? AND r.status=? AND r.expires_at >= ?), 0)),
			?, ?, ?
		FROM environment_policies p
		WHERE p.environment_id = ?
		  AND p.budget_tokens_total - p.budget_used -
			COALESCE((SELECT SUM(r2.amount) FROM environment_reservations r2
				WHERE r2.environment_id=p.environment_id AND r2.kind=? AND r2.status=? AND r2.expires_at >= ?), 0) > 0`,
		id, environmentID, strings.TrimSpace(conversationID), strings.TrimSpace(runKey),
		environmentReservationTokens, requested,
		environmentReservationTokens, environmentReservationActive, nowSQL,
		environmentReservationActive, nowSQL, formatSQLiteUTC(now.Add(environmentReservationTTL)),
		environmentID,
		environmentReservationTokens, environmentReservationActive, nowSQL)
	if err != nil {
		return "", 0, err
	}
	var amount int
	if err := db.QueryRow(`SELECT amount FROM environment_reservations WHERE id=?`, id).Scan(&amount); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", 0, EnvironmentBudgetExhausted
		}
		return "", 0, err
	}
	if amount <= 0 {
		return "", 0, EnvironmentBudgetExhausted
	}
	return id, amount, nil
}

// CommitEnvironmentTokens reconciles a reservation with actual consumption and
// releases the unused remainder. Committing twice is a no-op.
func (db *DB) CommitEnvironmentTokens(reservationID string, used int) {
	reservationID = strings.TrimSpace(reservationID)
	if reservationID == "" {
		return
	}
	db.reservationMu.Lock()
	defer db.reservationMu.Unlock()
	var amount int
	var status string
	if err := db.QueryRow(`SELECT amount, status FROM environment_reservations WHERE id=?`, reservationID).Scan(&amount, &status); err != nil || status != environmentReservationActive {
		return
	}
	if used < 0 {
		used = 0
	}
	if used > amount {
		used = amount
	}
	if _, err := db.Exec(`UPDATE environment_reservations SET status=?, used=? WHERE id=? AND status=?`,
		environmentReservationCommitted, used, reservationID, environmentReservationActive); err != nil {
		return
	}
	_, _ = db.Exec(`UPDATE environment_policies SET budget_used = COALESCE(budget_used,0) + ? WHERE environment_id =
		(SELECT environment_id FROM environment_reservations WHERE id=?)`, used, reservationID)
}

// ReleaseEnvironmentReservation releases an unused reservation.
func (db *DB) ReleaseEnvironmentReservation(reservationID string) {
	reservationID = strings.TrimSpace(reservationID)
	if reservationID == "" {
		return
	}
	db.reservationMu.Lock()
	defer db.reservationMu.Unlock()
	_, _ = db.Exec(`UPDATE environment_reservations SET status=? WHERE id=? AND status=?`,
		environmentReservationReleased, reservationID, environmentReservationActive)
}
