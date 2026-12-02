package breachintel

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"veritysec/internal/mcp"
	"veritysec/internal/mcp/builtin"
	"veritysec/internal/websearch"

	"go.uber.org/zap"
)

func RegisterTools(mcpServer *mcp.Server, store *Store, logger *zap.Logger) {
	registerSearchBreachIntelTool(mcpServer, store, logger)
	registerIngestBreachReportTool(mcpServer, store, logger)
}

func registerSearchBreachIntelTool(mcpServer *mcp.Server, store *Store, logger *zap.Logger) {
	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolSearchBreachIntel,
		Description: "Search the breach intelligence database for real-world incidents, CISA KEV entries, and security advisories. " +
			"Use this during engagements to find historical breaches affecting similar software, attack patterns, or CVEs. " +
			"Results include TTPs, affected software, MITRE ATT&CK IDs, lessons learned, and defensive failures.",
		ShortDescription: "Search breach intelligence for historical incidents and attack patterns",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"keyword": map[string]interface{}{
					"type":        "string",
					"description": "Search term: CVE ID, software name, attack technique, vendor, or free text.",
				},
				"limit": map[string]interface{}{
					"type":        "integer",
					"description": "Max results to return (default 20, max 100).",
				},
			},
			"required": []string{"keyword"},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		keyword, _ := args["keyword"].(string)
		if keyword == "" {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "keyword is required"}}, IsError: true}, nil
		}
		limit := 20
		if l, ok := args["limit"].(float64); ok && l > 0 {
			limit = int(l)
		}

		records, err := store.Search(keyword, limit)
		if err != nil {
			logger.Error("breach intel search failed", zap.Error(err))
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: fmt.Sprintf("search failed: %v", err)}}, IsError: true}, nil
		}

		if len(records) == 0 {
			count, _ := store.Count()
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: fmt.Sprintf(
				"No breach intel matched '%s'. The database has %d records total. Try different keywords or check available data with a broader search.", keyword, count)}}}, nil
		}

		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: formatRecords(records)}}}, nil
	})
	logger.Debug("breach intel search tool registered", zap.String("tool", builtin.ToolSearchBreachIntel))
}

func registerIngestBreachReportTool(mcpServer *mcp.Server, store *Store, logger *zap.Logger) {
	mcpServer.RegisterTool(mcp.Tool{
		Name: builtin.ToolIngestBreachReport,
		Description: "Manually ingest a breach report or security advisory into the breach intelligence database. " +
			"Provide either a URL to fetch and analyze, or raw text of the report. " +
			"The tool extracts structured fields: affected software, attack vectors, CVEs, MITRE ATT&CK IDs, " +
			"misconfigurations, impact, and lessons learned. Use this when the user shares a breach report or advisory link.",
		ShortDescription: "Import a breach report (URL or text) into the breach intel database",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url": map[string]interface{}{
					"type":        "string",
					"description": "URL of the breach report to fetch and ingest.",
				},
				"text": map[string]interface{}{
					"type":        "string",
					"description": "Raw text of the breach report (if no URL).",
				},
				"title": map[string]interface{}{
					"type":        "string",
					"description": "Title for the breach record.",
				},
				"summary": map[string]interface{}{
					"type":        "string",
					"description": "Brief summary of what happened in the breach.",
				},
				"affected_software": map[string]interface{}{
					"type":        "string",
					"description": "Comma-separated list of affected software/products with version ranges if known.",
				},
				"attack_vector": map[string]interface{}{
					"type":        "string",
					"description": "How the attackers gained initial access and progressed (e.g., phishing, RCE, credential stuffing).",
				},
				"mitre_attack_ids": map[string]interface{}{
					"type":        "string",
					"description": "Comma-separated MITRE ATT&CK technique IDs (e.g., T1566.001, T1059.001).",
				},
				"cve_ids": map[string]interface{}{
					"type":        "string",
					"description": "Comma-separated CVE IDs referenced in the breach.",
				},
				"misconfig_details": map[string]interface{}{
					"type":        "string",
					"description": "Misconfigurations that enabled or worsened the breach.",
				},
				"lateral_movement": map[string]interface{}{
					"type":        "string",
					"description": "How attackers moved within the environment after initial access.",
				},
				"impact": map[string]interface{}{
					"type":        "string",
					"description": "Business/technical impact: data exfiltrated, services disrupted, ransom paid, etc.",
				},
				"defenses_failed_why": map[string]interface{}{
					"type":        "string",
					"description": "Why existing defenses failed to prevent or detect the breach.",
				},
				"lessons": map[string]interface{}{
					"type":        "string",
					"description": "Key lessons learned and recommended remediations.",
				},
			},
		},
	}, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		str := func(k string) string {
			v, _ := args[k].(string)
			return strings.TrimSpace(v)
		}

		urlStr := str("url")
		text := str("text")
		title := str("title")

		if urlStr == "" && text == "" && title == "" {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: "provide at least a url, text, or title"}}, IsError: true}, nil
		}

		sourceURL := urlStr
		source := "manual"

		if urlStr != "" && text == "" {
			_, fetched, err := websearch.Fetch(ctx, urlStr)
			if err != nil {
				return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: fmt.Sprintf("failed to fetch URL: %v", err)}}, IsError: true}, nil
			}
			text = fetched
			source = urlStr
		}

		if title == "" {
			if urlStr != "" {
				title = "Breach Report: " + urlStr
			} else if len(text) > 80 {
				title = text[:80] + "..."
			} else {
				title = text
			}
		}

		summary := str("summary")
		if summary == "" && len(text) > 500 {
			summary = text[:500] + "..."
		} else if summary == "" {
			summary = text
		}

		rec := &BreachRecord{
			Title:            title,
			Source:           source,
			SourceURL:        sourceURL,
			PublishedAt:      extractPublishedDate(text),
			Summary:          summary,
			AffectedSoftware: str("affected_software"),
			AttackVector:     str("attack_vector"),
			MitreAttackIDs:   str("mitre_attack_ids"),
			CVEIDs:           str("cve_ids"),
			MisconfigDetails: str("misconfig_details"),
			LateralMovement:  str("lateral_movement"),
			Impact:           str("impact"),
			DefensesFailedWhy: str("defenses_failed_why"),
			Lessons:          str("lessons"),
			FeedName:         "manual",
		}

		saved, err := store.Upsert(rec)
		if err != nil {
			logger.Error("breach intel ingest failed", zap.Error(err))
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: fmt.Sprintf("failed to save: %v", err)}}, IsError: true}, nil
		}

		result := fmt.Sprintf("Breach record saved (ID: %s)\nTitle: %s\n", saved.ID, saved.Title)
		if saved.CVEIDs != "" {
			result += "CVEs: " + saved.CVEIDs + "\n"
		}
		if saved.AffectedSoftware != "" {
			result += "Affected: " + saved.AffectedSoftware + "\n"
		}
		if saved.MitreAttackIDs != "" {
			result += "MITRE ATT&CK: " + saved.MitreAttackIDs + "\n"
		}

		if text != "" {
			hint := "\n---\nThe raw report text is available for further analysis. "
			hint += "Consider extracting additional structured fields (attack_vector, mitre_attack_ids, cve_ids, etc.) "
			hint += "by calling this tool again with the same ID and the extracted fields."
			result += hint
		}

		return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: result}}}, nil
	})
	logger.Debug("breach intel ingest tool registered", zap.String("tool", builtin.ToolIngestBreachReport))
}

func formatRecords(records []*BreachRecord) string {
	type compactRecord struct {
		ID               string `json:"id"`
		Title            string `json:"title"`
		Source           string `json:"source"`
		Published        string `json:"published,omitempty"`
		Summary          string `json:"summary,omitempty"`
		AffectedSoftware string `json:"affected_software,omitempty"`
		AttackVector     string `json:"attack_vector,omitempty"`
		MitreAttackIDs   string `json:"mitre_attack_ids,omitempty"`
		CVEIDs           string `json:"cve_ids,omitempty"`
		Impact           string `json:"impact,omitempty"`
		Lessons          string `json:"lessons,omitempty"`
	}

	out := make([]compactRecord, 0, len(records))
	for _, r := range records {
		summary := r.Summary
		if len(summary) > 500 {
			summary = summary[:500] + "..."
		}
		cr := compactRecord{
			ID:               r.ID,
			Title:            r.Title,
			Source:           r.Source,
			Summary:          summary,
			AffectedSoftware: r.AffectedSoftware,
			AttackVector:     r.AttackVector,
			MitreAttackIDs:   r.MitreAttackIDs,
			CVEIDs:           r.CVEIDs,
			Impact:           r.Impact,
			Lessons:          r.Lessons,
		}
		if !r.PublishedAt.IsZero() {
			cr.Published = r.PublishedAt.Format("2006-01-02")
		}
		out = append(out, cr)
	}

	b, _ := json.MarshalIndent(map[string]interface{}{
		"count":   len(out),
		"records": out,
	}, "", "  ")
	return string(b)
}

func extractPublishedDate(text string) time.Time {
	return time.Now().UTC()
}
