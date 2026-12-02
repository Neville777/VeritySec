package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"veritysec/internal/database"

	"go.uber.org/zap"
)

func TestSearchCVEsFiltersAndOrders(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "cve.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	rows := []struct{ id, vendor string; cvss float64 }{
		{"CVE-2099-0001", "openssl", 9.8},
		{"CVE-2099-0002", "openssl", 5.0},
	}
	for i, r := range rows {
		if _, err := db.Exec(`INSERT INTO cve_cache (cve_id, description, cvss_score, published_at, affected_vendor)
			VALUES (?, 'test', ?, datetime('now', ?), ?)`, r.id, r.cvss, "-"+string(rune('1'+i))+" days", r.vendor); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO cve_cache (cve_id, description, cvss_score, published_at, affected_vendor)
		VALUES ('CVE-2099-0003', 'old', 9.9, datetime('now', '-90 days'), 'openssl')`); err != nil {
		t.Fatal(err)
	}

	out, err := searchCVEs(context.Background(), db, map[string]interface{}{"vendor": "openssl"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "CVE-2099-0003") {
		t.Fatalf("old CVE leaked into 30-day window: %s", out)
	}
	if !strings.Contains(out, "CVE-2099-0002") || strings.Index(out, "CVE-2099-0001") > strings.Index(out, "CVE-2099-0002") {
		t.Fatalf("expected newest first: %s", out)
	}

	out, _ = searchCVEs(context.Background(), db, map[string]interface{}{"vendor": "openssl", "min_cvss": 9.0})
	if strings.Contains(out, "CVE-2099-0002") || !strings.Contains(out, "CVE-2099-0001") {
		t.Fatalf("min_cvss filter wrong: %s", out)
	}
}
