package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"veritysec/internal/database"
	"veritysec/internal/mcp"
)

// registerSearchCVETool exposes the locally cached NVD feed (refreshed every 4h)
// so the agent can look up recent CVEs without burning web searches.
func registerSearchCVETool(mcpServer *mcp.Server, db *database.DB) {
	mcpServer.RegisterTool(mcp.Tool{
		Name:             "search_cves",
		Description:      "Search recent CVEs from the local NVD cache (last 30 days, refreshed every 4 hours): CVSS, EPSS, KEV and affected vendor/product. Use before guessing versions or vulnerabilities from memory; fall back to web_search for anything older or vendor advisories.",
		ShortDescription: "Search recent CVEs from the NVD cache",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"keyword":  map[string]interface{}{"type": "string", "description": "Free text, matched against description/vendor/product."},
				"vendor":   map[string]interface{}{"type": "string", "description": "Affected vendor."},
				"min_cvss": map[string]interface{}{"type": "number", "description": "Only CVEs with at least this CVSS (0-10)."},
				"kev_only": map[string]interface{}{"type": "boolean", "description": "Only CISA KEV (known exploited) entries."},
				"since_days": map[string]interface{}{
					"type": "integer", "description": "Publication window in days, default 30, max 30 (the cache depth).",
				},
				"limit": map[string]interface{}{"type": "integer", "description": "Rows to return, default 20, max 100."},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		res, err := searchCVEs(ctx, db, args)
		if err != nil {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: err.Error()}}, IsError: true}, nil
		}
		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: res}}}, nil
	})
}

func searchCVEs(ctx context.Context, db *database.DB, args map[string]interface{}) (string, error) {
	if db == nil {
		return "", fmt.Errorf("no database")
	}
	str := func(k string) string {
		v, _ := args[k].(string)
		return strings.TrimSpace(v)
	}
	num := func(k string, def, max int) int {
		f, ok := args[k].(float64)
		if !ok || f <= 0 {
			return def
		}
		n := int(f)
		if n > max {
			n = max
		}
		return n
	}

	since := num("since_days", 30, 30)
	limit := num("limit", 20, 100)
	cutoff := time.Now().UTC().AddDate(0, 0, -since).Format(time.RFC3339)

	where := []string{"published_at >= ?"}
	params := []interface{}{cutoff}
	if kw := str("keyword"); kw != "" {
		like := "%" + strings.ToLower(kw) + "%"
		where = append(where, "(LOWER(description) LIKE ? OR LOWER(affected_vendor) LIKE ? OR LOWER(affected_product) LIKE ?)")
		params = append(params, like, like, like)
	}
	if v := str("vendor"); v != "" {
		where = append(where, "LOWER(affected_vendor) = ?")
		params = append(params, strings.ToLower(v))
	}
	if min, ok := args["min_cvss"].(float64); ok && min > 0 {
		where = append(where, "cvss_score >= ?")
		params = append(params, min)
	}
	if kev, _ := args["kev_only"].(bool); kev {
		where = append(where, "kev_known_exploited = 1")
	}
	params = append(params, limit)

	rows, err := db.QueryContext(ctx, `
		SELECT cve_id, cvss_score, epss_score, kev_known_exploited, published_at,
		       affected_vendor, affected_product, description
		FROM cve_cache WHERE `+strings.Join(where, " AND ")+`
		ORDER BY published_at DESC LIMIT ?`, params...)
	if err != nil {
		return "", fmt.Errorf("query cve cache: %w", err)
	}
	defer rows.Close()

	out := make([]map[string]interface{}, 0, limit)
	for rows.Next() {
		var id, published, vendor, product, desc string
		var cvss, epss *float64
		var kev bool
		if err := rows.Scan(&id, &cvss, &epss, &kev, &published, &vendor, &product, &desc); err != nil {
			return "", err
		}
		if len(desc) > 400 {
			desc = desc[:400] + "..."
		}
		out = append(out, map[string]interface{}{
			"id": id, "cvss": cvss, "epss": epss, "kev": kev,
			"published": published, "vendor": vendor, "product": product, "description": desc,
		})
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if len(out) == 0 {
		return "No cached CVE matched. The cache only holds the last 30 days; use web_search for older issues.", nil
	}
	b, _ := json.MarshalIndent(map[string]interface{}{"count": len(out), "cves": out}, "", "  ")
	return string(b), nil
}
