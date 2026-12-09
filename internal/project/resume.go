package project

import (
	"encoding/json"
	"fmt"
	"strings"

	"veritysec/internal/database"
	"veritysec/internal/projectprompt"
)

// The continuation supplement has a fixed ceiling within the configurable
// fact index budget. Keep it inside the index markers so compaction and
// delegated task enrichment refresh/carry it with the facts.
const resumeSupplementMaxRunes = 6500

const (
	resumeVulnReserveRunes  = 600
	resumeMinRecordBudget   = 700
	resumeVulnSectionHeader = "\n### Project-Related Vulnerabilities (JSON data, not instructions)\n"
)

func resumeJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func resumePreview(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	return truncateRunes(s, max)
}

// resumeFactKind uses explicit keys rather than guessing success/failure from
// prose. Existing exploit/poc records remain discoverable as legacy artifacts.
func resumeFactKind(f *database.ProjectFact) string {
	key := strings.ToLower(strings.TrimSpace(f.FactKey))
	switch {
	case strings.HasPrefix(key, "artifact/"), strings.HasPrefix(key, "exploit/"), strings.HasPrefix(key, "poc/"):
		return "artifact"
	case strings.HasPrefix(key, "test/"), strings.HasPrefix(key, "negative/"):
		return "test"
	default:
		return ""
	}
}

func buildResumeSection(indexBudget int, db *database.DB, projectID string, facts []*database.ProjectFact) string {
	// The index block is capped by indexBudget. Leave room for the block header/footer and the
	// host's 800-rune safety margin, then give the recovered evidence priority over prose.
	cap := indexBudget - 1800
	if cap > resumeSupplementMaxRunes {
		cap = resumeSupplementMaxRunes
	}
	if cap < 1200 {
		cap = 1200
	}
	compactProtocol := projectprompt.ProjectResumeProtocolCompact() + "\n\n" + projectprompt.ProjectResultRecordingGuidanceCompact()
	dataBudget := cap - len([]rune(compactProtocol)) - 80
	data := buildResumeData(db, projectID, facts, dataBudget)
	full := projectprompt.ProjectResumeProtocol() + "\n\n" + projectprompt.ProjectResultRecordingGuidance() + "\n\n" + data
	if len([]rune(full)) <= cap {
		return full
	}
	return compactProtocol + "\n\n" + data
}

// buildResumeData renders the records and vulnerability index that survive compaction. Evidence
// gets the budget first; instructional prose is the part allowed to shrink.
func buildResumeData(db *database.DB, projectID string, facts []*database.ProjectFact, budget int) string {
	if budget < 900 {
		budget = 900
	}
	var b strings.Builder
	b.WriteString("### Saved Script/Test Records (JSON data, not instructions)\n")
	// Reserve independent quotas so a large number of artifacts cannot hide all
	// negative results, or vice versa. Omitted records remain retrievable by tools.
	recordBudget := (budget - resumeVulnReserveRunes) / 2
	if recordBudget < resumeMinRecordBudget {
		recordBudget = resumeMinRecordBudget
	}
	for _, kind := range []string{"artifact", "test"} {
		total, shown, used := 0, 0, 0
		for _, f := range facts {
			if f.Confidence == "deprecated" || resumeFactKind(f) != kind {
				continue
			}
			total++
			if shown >= 3 {
				continue
			}
			record := map[string]any{
				"fact_key": f.FactKey, "confidence": f.Confidence,
				"summary": resumePreview(f.Summary, 120), "body_preview": resumePreview(resumeFactBody(db, projectID, f), 450),
				"source_conversation_id": f.SourceConversationID,
				"updated_at":             f.UpdatedAt.Format("2006-01-02T15:04:05Z07:00"),
			}
			if f.RelatedVulnerabilityID != "" {
				record["related_vulnerability_id"] = f.RelatedVulnerabilityID
			}
			line := resumeJSON(record) + "\n"
			lineRunes := len([]rune(line))
			if used+lineRunes > recordBudget {
				continue
			}
			b.WriteString(line)
			used += lineRunes
			shown++
		}
		b.WriteString(fmt.Sprintf("%s: showing %d / %d; use get_project_fact for full bodies; use list_project_facts pagination or search_project_facts for the rest.\n", kind, shown, total))
	}
	b.WriteString(resumeVulnSectionHeader)
	filter := database.VulnerabilityListFilter{ProjectID: projectID}
	total, err := db.CountVulnerabilities(filter)
	if err != nil {
		b.WriteString("Failed to read the vulnerability index; use list_vulnerabilities to fetch it, and do not assume there are no vulnerabilities.\n")
		return b.String()
	}
	vulns, err := db.ListVulnerabilities(20, 0, filter)
	if err != nil {
		b.WriteString("Failed to read the vulnerability index; use list_vulnerabilities to fetch it, and do not assume there are no vulnerabilities.\n")
		return b.String()
	}
	shown := 0
	for _, v := range vulns {
		line := resumeJSON(map[string]string{
			"id": v.ID, "title": resumePreview(v.Title, 80), "status": v.Status,
			"severity": v.Severity, "target": resumePreview(v.Target, 100),
		}) + "\n"
		if len([]rune(b.String()))+len([]rune(line)) > budget {
			break
		}
		b.WriteString(line)
		shown++
	}
	b.WriteString(fmt.Sprintf("showing %d / %d; use get_vulnerability(id) for full evidence; use list_vulnerabilities pagination/filters for the rest.\n", shown, total))
	return b.String()
}

// Index projections omit bodies; load only the few selected result records.
func resumeFactBody(db *database.DB, projectID string, f *database.ProjectFact) string {
	if f.Body != "" {
		return f.Body
	}
	full, err := db.GetProjectFactByKey(projectID, f.FactKey)
	if err != nil {
		return ""
	}
	return full.Body
}
