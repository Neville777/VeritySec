package breachintel

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"veritysec/internal/database"

	"github.com/google/uuid"
)

// Store handles breach intelligence persistence in SQLite.
type Store struct {
	db *database.DB
}

func NewStore(db *database.DB) *Store {
	s := &Store{db: db}
	s.migrate()
	return s
}

func (s *Store) migrate() {
	s.db.Exec(`CREATE TABLE IF NOT EXISTS breach_intel (
		id TEXT PRIMARY KEY,
		title TEXT NOT NULL,
		source TEXT NOT NULL DEFAULT '',
		source_url TEXT NOT NULL DEFAULT '',
		published_at DATETIME,
		summary TEXT NOT NULL DEFAULT '',
		affected_software TEXT NOT NULL DEFAULT '',
		attack_vector TEXT NOT NULL DEFAULT '',
		mitre_attack_ids TEXT NOT NULL DEFAULT '',
		cve_ids TEXT NOT NULL DEFAULT '',
		misconfig_details TEXT NOT NULL DEFAULT '',
		lateral_movement TEXT NOT NULL DEFAULT '',
		impact TEXT NOT NULL DEFAULT '',
		defenses_failed_why TEXT NOT NULL DEFAULT '',
		lessons TEXT NOT NULL DEFAULT '',
		feed_name TEXT NOT NULL DEFAULT '',
		created_at DATETIME NOT NULL,
		updated_at DATETIME NOT NULL
	)`)
	s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_breach_intel_feed ON breach_intel(feed_name)`)
	s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_breach_intel_published ON breach_intel(published_at)`)
	s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_breach_intel_source_url ON breach_intel(source_url)`)

	// Drop old broken triggers/FTS from earlier migration (content= external content doesn't
	// work with TEXT PRIMARY KEY tables since they lack a rowid).
	s.db.Exec(`DROP TRIGGER IF EXISTS breach_intel_ai`)
	s.db.Exec(`DROP TRIGGER IF EXISTS breach_intel_ad`)
	s.db.Exec(`DROP TRIGGER IF EXISTS breach_intel_au`)
	s.db.Exec(`DROP TABLE IF EXISTS breach_intel_fts`)

	// Standalone FTS5 table (not external-content): stores its own copy of the searchable text,
	// indexed by the breach record ID. We sync it manually in Upsert/Delete.
	s.db.Exec(`CREATE VIRTUAL TABLE IF NOT EXISTS breach_intel_fts USING fts5(
		id UNINDEXED, title, summary, affected_software, attack_vector,
		mitre_attack_ids, cve_ids, impact, lessons
	)`)

	// Backfill FTS if the main table has data but FTS is empty.
	var ftsCount int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM breach_intel_fts").Scan(&ftsCount); err == nil && ftsCount == 0 {
		var mainCount int
		if err := s.db.QueryRow("SELECT COUNT(*) FROM breach_intel").Scan(&mainCount); err == nil && mainCount > 0 {
			s.db.Exec(`INSERT INTO breach_intel_fts(id, title, summary, affected_software, attack_vector, mitre_attack_ids, cve_ids, impact, lessons)
				SELECT id, title, summary, affected_software, attack_vector, mitre_attack_ids, cve_ids, impact, lessons FROM breach_intel`)
		}
	}
}

func (s *Store) Upsert(r *BreachRecord) (*BreachRecord, error) {
	now := time.Now().UTC()
	if r.ID == "" {
		r.ID = uuid.New().String()
	}
	r.UpdatedAt = now
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}

	_, err := s.db.Exec(`INSERT INTO breach_intel
		(id, title, source, source_url, published_at, summary, affected_software,
		 attack_vector, mitre_attack_ids, cve_ids, misconfig_details, lateral_movement,
		 impact, defenses_failed_why, lessons, feed_name, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
		  title=excluded.title, source=excluded.source, source_url=excluded.source_url,
		  published_at=excluded.published_at, summary=excluded.summary,
		  affected_software=excluded.affected_software, attack_vector=excluded.attack_vector,
		  mitre_attack_ids=excluded.mitre_attack_ids, cve_ids=excluded.cve_ids,
		  misconfig_details=excluded.misconfig_details, lateral_movement=excluded.lateral_movement,
		  impact=excluded.impact, defenses_failed_why=excluded.defenses_failed_why,
		  lessons=excluded.lessons, feed_name=excluded.feed_name, updated_at=excluded.updated_at`,
		r.ID, r.Title, r.Source, r.SourceURL, r.PublishedAt, r.Summary, r.AffectedSoftware,
		r.AttackVector, r.MitreAttackIDs, r.CVEIDs, r.MisconfigDetails, r.LateralMovement,
		r.Impact, r.DefensesFailedWhy, r.Lessons, r.FeedName, r.CreatedAt, r.UpdatedAt)
	if err != nil {
		return r, err
	}

	// Sync FTS: delete old entry then insert new.
	s.db.Exec(`DELETE FROM breach_intel_fts WHERE id = ?`, r.ID)
	s.db.Exec(`INSERT INTO breach_intel_fts(id, title, summary, affected_software, attack_vector, mitre_attack_ids, cve_ids, impact, lessons)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.Title, r.Summary, r.AffectedSoftware, r.AttackVector, r.MitreAttackIDs, r.CVEIDs, r.Impact, r.Lessons)
	return r, nil
}

func (s *Store) Get(id string) (*BreachRecord, error) {
	r := &BreachRecord{}
	err := s.db.QueryRow(`SELECT id, title, source, source_url, published_at, summary,
		affected_software, attack_vector, mitre_attack_ids, cve_ids, misconfig_details,
		lateral_movement, impact, defenses_failed_why, lessons, feed_name, created_at, updated_at
		FROM breach_intel WHERE id = ?`, id).Scan(
		&r.ID, &r.Title, &r.Source, &r.SourceURL, &r.PublishedAt, &r.Summary,
		&r.AffectedSoftware, &r.AttackVector, &r.MitreAttackIDs, &r.CVEIDs,
		&r.MisconfigDetails, &r.LateralMovement, &r.Impact, &r.DefensesFailedWhy,
		&r.Lessons, &r.FeedName, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (s *Store) Search(keyword string, limit int) ([]*BreachRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	// FTS5 search with rank ordering — much faster than 6x LIKE scans.
	ftsQuery := ftsEscape(keyword)
	rows, err := s.db.Query(`SELECT b.id, b.title, b.source, b.source_url, b.published_at, b.summary,
		b.affected_software, b.attack_vector, b.mitre_attack_ids, b.cve_ids, b.misconfig_details,
		b.lateral_movement, b.impact, b.defenses_failed_why, b.lessons, b.feed_name, b.created_at, b.updated_at
		FROM breach_intel_fts f
		JOIN breach_intel b ON b.id = f.id
		WHERE breach_intel_fts MATCH ?
		ORDER BY f.rank LIMIT ?`, ftsQuery, limit)
	if err != nil {
		return s.searchFallback(keyword, limit)
	}
	defer rows.Close()
	results, err := scanRecords(rows)
	if err != nil {
		return s.searchFallback(keyword, limit)
	}
	return results, nil
}

// LIKE-based fallback if FTS5 is unavailable or query fails.
func (s *Store) searchFallback(keyword string, limit int) ([]*BreachRecord, error) {
	like := "%" + strings.ToLower(keyword) + "%"
	rows, err := s.db.Query(`SELECT id, title, source, source_url, published_at, summary,
		affected_software, attack_vector, mitre_attack_ids, cve_ids, misconfig_details,
		lateral_movement, impact, defenses_failed_why, lessons, feed_name, created_at, updated_at
		FROM breach_intel
		WHERE LOWER(title) LIKE ? OR LOWER(summary) LIKE ? OR LOWER(affected_software) LIKE ?
		   OR LOWER(cve_ids) LIKE ? OR LOWER(attack_vector) LIKE ? OR LOWER(mitre_attack_ids) LIKE ?
		ORDER BY published_at DESC LIMIT ?`,
		like, like, like, like, like, like, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRecords(rows)
}

// ftsEscape turns a user query into a safe FTS5 match expression.
// Wraps each token in quotes and joins with OR for broad matching.
func ftsEscape(s string) string {
	tokens := strings.Fields(s)
	if len(tokens) == 0 {
		return `""`
	}
	escaped := make([]string, 0, len(tokens))
	for _, t := range tokens {
		t = strings.ReplaceAll(t, `"`, `""`)
		escaped = append(escaped, `"`+t+`"`)
	}
	return strings.Join(escaped, " OR ")
}

func (s *Store) List(limit, offset int) ([]*BreachRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT id, title, source, source_url, published_at, summary,
		affected_software, attack_vector, mitre_attack_ids, cve_ids, misconfig_details,
		lateral_movement, impact, defenses_failed_why, lessons, feed_name, created_at, updated_at
		FROM breach_intel ORDER BY published_at DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanRecords(rows)
}

func (s *Store) Count() (int, error) {
	var count int
	err := s.db.QueryRow("SELECT COUNT(*) FROM breach_intel").Scan(&count)
	return count, err
}

func (s *Store) ExistsBySourceURL(sourceURL string) (bool, error) {
	var count int
	err := s.db.QueryRow("SELECT COUNT(*) FROM breach_intel WHERE source_url = ?", sourceURL).Scan(&count)
	return count > 0, err
}

func (s *Store) DeleteByFeed(feedName string) (int64, error) {
	// Clean FTS entries for records being deleted.
	s.db.Exec(`DELETE FROM breach_intel_fts WHERE id IN (SELECT id FROM breach_intel WHERE feed_name = ?)`, feedName)
	res, err := s.db.Exec("DELETE FROM breach_intel WHERE feed_name = ?", feedName)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func scanRecords(rows *sql.Rows) ([]*BreachRecord, error) {
	var out []*BreachRecord
	for rows.Next() {
		r := &BreachRecord{}
		if err := rows.Scan(
			&r.ID, &r.Title, &r.Source, &r.SourceURL, &r.PublishedAt, &r.Summary,
			&r.AffectedSoftware, &r.AttackVector, &r.MitreAttackIDs, &r.CVEIDs,
			&r.MisconfigDetails, &r.LateralMovement, &r.Impact, &r.DefensesFailedWhy,
			&r.Lessons, &r.FeedName, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan breach record: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
