package breachintel

import "time"

// BreachRecord is a structured representation of a real-world breach or incident
// that the AI agent can reference during engagements.
type BreachRecord struct {
	ID                string    `json:"id"`
	Title             string    `json:"title"`
	Source            string    `json:"source"`
	SourceURL         string    `json:"source_url"`
	PublishedAt       time.Time `json:"published_at"`
	Summary           string    `json:"summary"`
	AffectedSoftware  string    `json:"affected_software"`
	AttackVector      string    `json:"attack_vector"`
	MitreAttackIDs    string    `json:"mitre_attack_ids"`
	CVEIDs            string    `json:"cve_ids"`
	MisconfigDetails  string    `json:"misconfig_details"`
	LateralMovement   string    `json:"lateral_movement"`
	Impact            string    `json:"impact"`
	DefensesFailedWhy string    `json:"defenses_failed_why"`
	Lessons           string    `json:"lessons"`
	FeedName          string    `json:"feed_name"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// IngestRequest is the input for manual breach report ingestion.
type IngestRequest struct {
	URL  string `json:"url"`
	Text string `json:"text"`
}

// FeedSource defines a public threat intelligence feed.
type FeedSource struct {
	Name     string
	URL      string
	FeedType string // "rss", "json_api", "cisa_kev"
}

var DefaultFeeds = []FeedSource{
	{Name: "CISA KEV", URL: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", FeedType: "cisa_kev"},
	{Name: "CISA Alerts", URL: "https://www.cisa.gov/cybersecurity-advisories/all.xml", FeedType: "rss"},
	{Name: "US-CERT NCAS", URL: "https://www.cisa.gov/uscert/ncas/current-activity.xml", FeedType: "rss"},
}
