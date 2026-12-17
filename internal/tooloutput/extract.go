package tooloutput

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// SummaryMinBytes is the size above which a recognized tool output is replaced by a compact
// summary. Smaller outputs stay verbatim to avoid summary overhead.
const SummaryMinBytes = 1500

const (
	maxSummaryItems         = 25
	maxSummaryPorts         = 100
	maxSummaryTemplates     = 12
	webPreviewRunes         = 1200
	maxSummaryArtifactBytes = 32 << 20
)

// Extraction is the compact model-facing form of a structured tool result. RawOutput points at
// the full artifact; nothing is discarded.
type Extraction struct {
	Tool           string         `json:"tool"`
	Status         string         `json:"status"`
	Summary        map[string]any `json:"summary"`
	UnparsedOutput bool           `json:"unparsed_output"`
	RawOutput      string         `json:"raw_output,omitempty"`
	RawBytes       int            `json:"raw_bytes"`
	RawLines       int            `json:"raw_lines"`
	ExecutionID    string         `json:"execution_id,omitempty"`
	ArtifactIDs    []string       `json:"artifact_ids,omitempty"`
}

func extractionStatus(unparsed bool) string {
	if unparsed {
		return "partial"
	}
	return "completed"
}

var (
	nmapPortRE      = regexp.MustCompile(`^(\d{1,5})/(tcp|udp)\s+(\w+)\s+(\S+)(?:\s+(.*))?$`)
	nmapDoneRE      = regexp.MustCompile(`Nmap done: (\d+) IP address(?:es)? \((\d+) host(?:s)? up\)`)
	masscanPortRE   = regexp.MustCompile(`Discovered open port (\d+)/(tcp|udp) on (\S+)`)
	ffufTextRE      = regexp.MustCompile(`^(\S+)\s+\[Status:\s*(\d+),\s*Size:\s*(\d+)`)
	gobusterTextRE  = regexp.MustCompile(`^(\/\S*)\s+\(Status:\s*(\d+)\)(?:\s+\[Size:\s*(\d+)\])?`)
	dirsearchTextRE = regexp.MustCompile(`^(\d{3})\s+-\s+([\d.]+[KMG]?B)\s+-\s+(\/\S*)`)
	feroxTextRE     = regexp.MustCompile(`^(\d{3})\s+\w+\s+.*?\s+(https?://\S+)`)
	nucleiTextRE    = regexp.MustCompile(`^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)`)
	titleRE         = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
)

// SummarizeOrBound returns a compact structured summary plus a pointer to the full raw output.
// Unknown or unstructured outputs fall back to the existing head/tail spill behavior.
func SummarizeOrBound(toolName, full string, maxBytes int, opts SpillOpts) string {
	if strings.HasPrefix(strings.TrimSpace(full), "<result-summary>") {
		return full
	}
	if len(full) < SummaryMinBytes {
		return BoundWithSpill(full, maxBytes, opts)
	}
	extraction, ok := Extract(toolName, full)
	if !ok {
		return BoundWithSpill(full, maxBytes, opts)
	}
	path, err := WriteTruncFile(opts, full)
	if err != nil {
		return BoundWithSpill(full, maxBytes, opts)
	}
	summary, ok := formatExtraction(extraction, path, len(full), strings.Count(full, "\n")+1, opts, maxBytes)
	if !ok {
		return BoundWithSpill(full, maxBytes, opts)
	}
	return summary
}

// SummarizeArtifact summarizes an already-spilled raw artifact without rewriting it.
func SummarizeArtifact(toolName, path string, maxBytes int, opts SpillOpts) (string, bool) {
	if st, err := os.Stat(path); err != nil || st.Size() > maxSummaryArtifactBytes {
		return "", false
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) < SummaryMinBytes {
		return "", false
	}
	extraction, ok := Extract(toolName, string(data))
	if !ok {
		return "", false
	}
	return formatExtraction(extraction, path, len(data), strings.Count(string(data), "\n")+1, opts, maxBytes)
}

func formatExtraction(extraction Extraction, path string, originalBytes, rawLines int, opts SpillOpts, maxBytes int) (string, bool) {
	extraction.RawOutput = path
	extraction.RawBytes = originalBytes
	extraction.RawLines = rawLines
	extraction.ExecutionID = strings.TrimSpace(opts.ExecutionID)
	if extraction.ExecutionID != "" {
		extraction.ArtifactIDs = []string{extraction.ExecutionID}
	}

	b, err := json.Marshal(extraction)
	if err != nil {
		return "", false
	}
	summary := "<result-summary>\n" + string(b) +
		"\n</result-summary>\n<persisted-output>Full output saved to: " + path +
		"\nUse read_file with offset/limit and this exact absolute path; do not prepend the workspace directory.</persisted-output>"
	if maxBytes > 0 && len(summary) > maxBytes {
		extraction.Summary = compactSummary(extraction.Summary)
		if b, err = json.Marshal(extraction); err == nil {
			summary = "<result-summary>\n" + string(b) +
				"\n</result-summary>\n<persisted-output>Full output saved to: " + path + "</persisted-output>"
		}
	}
	if maxBytes > 0 && len(summary) > maxBytes {
		return "", false
	}
	return summary, true
}

func compactSummary(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		if k == "items" {
			out[k] = []any{}
			continue
		}
		out[k] = v
	}
	return out
}

// Extract classifies and summarizes a tool output. ok=false means no extractor matched or the
// output did not contain enough structure to summarize safely.
func Extract(toolName, full string) (Extraction, bool) {
	name := canonicalToolName(toolName)
	switch name {
	case "nmap":
		return extractNmap(full)
	case "masscan":
		return extractMasscan(full)
	case "nuclei":
		return extractNuclei(full)
	case "ffuf", "feroxbuster", "gobuster", "dirsearch", "dirb", "wfuzz":
		return extractDirectoryEnum(name, full)
	case "web_fetch", "web_browse", "web_firecrawl_scrape", "web_playwright_fetch":
		return extractWeb(full)
	case "katana", "gau", "waybackurls", "hakrawler":
		return extractURLList(full)
	default:
		return Extraction{}, false
	}
}

func canonicalToolName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndex(n, "__"); i >= 0 {
		n = n[i+2:]
	}
	n = strings.TrimPrefix(n, "mcp.")
	return n
}

type nmapPort struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Service  string `json:"service"`
	Version  string `json:"version,omitempty"`
}

func extractNmap(full string) (Extraction, bool) {
	hosts, up := 0, 0
	os := []string{}
	scriptLines := 0
	ports := make([]nmapPort, 0, 16)
	seen := map[string]bool{}
	for _, line := range strings.Split(full, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Nmap scan report for") {
			hosts++
		}
		if strings.HasPrefix(line, "Host is up") {
			up++
		}
		if m := nmapDoneRE.FindStringSubmatch(line); m != nil {
			hosts, _ = strconv.Atoi(m[1])
			up, _ = strconv.Atoi(m[2])
		}
		if strings.HasPrefix(line, "OS details:") || strings.HasPrefix(line, "Aggressive OS guesses:") {
			os = append(os, strings.TrimSpace(strings.SplitN(line, ":", 2)[1]))
		}
		if strings.HasPrefix(line, "|") || strings.HasPrefix(line, "|_") {
			scriptLines++
		}
		m := nmapPortRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if strings.ToLower(m[3]) != "open" {
			continue
		}
		port, _ := strconv.Atoi(m[1])
		key := fmt.Sprintf("%d/%s", port, m[2])
		if seen[key] || len(ports) >= maxSummaryPorts {
			continue
		}
		seen[key] = true
		ports = append(ports, nmapPort{Port: port, Protocol: m[2], Service: m[4], Version: strings.TrimSpace(m[5])})
	}
	parsed := hosts > 0 || len(ports) > 0 || strings.Contains(full, "Nmap done:")
	if !parsed {
		return Extraction{}, false
	}
	unparsed := !strings.Contains(full, "Nmap done:") && (len(ports) > 0 || hosts > 0)
	return Extraction{
		Status: extractionStatus(unparsed),
		Summary: map[string]any{
			"hosts_scanned":       hosts,
			"hosts_up":            up,
			"open_ports":          ports,
			"services_identified": len(ports),
			"os_matches":          os,
			"script_output_lines": scriptLines,
		},
		UnparsedOutput: unparsed,
	}, true
}

func extractMasscan(full string) (Extraction, bool) {
	ports := make([]nmapPort, 0, 16)
	hosts := map[string]bool{}
	for _, line := range strings.Split(full, "\n") {
		m := masscanPortRE.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		port, _ := strconv.Atoi(m[1])
		hosts[m[3]] = true
		ports = append(ports, nmapPort{Port: port, Protocol: m[2]})
	}
	if len(ports) == 0 {
		return Extraction{}, false
	}
	return Extraction{Status: "completed", Summary: map[string]any{
		"hosts": len(hosts), "open_ports": ports, "services_identified": len(ports),
	}}, true
}

type nucleiFinding struct {
	TemplateID  string   `json:"template-id"`
	MatcherName string   `json:"matcher-name"`
	Host        string   `json:"host"`
	MatchedAt   string   `json:"matched-at"`
	Extracted   []string `json:"extracted-results"`
	Info        struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
}

func extractNuclei(full string) (Extraction, bool) {
	var items []nucleiFinding
	unparsed := 0
	if trimmed := strings.TrimSpace(full); strings.HasPrefix(trimmed, "[") {
		var arr []nucleiFinding
		if json.Unmarshal([]byte(trimmed), &arr) == nil {
			items = append(items, arr...)
		}
	}
	for _, line := range strings.Split(full, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") {
			var f nucleiFinding
			if json.Unmarshal([]byte(line), &f) == nil && strings.TrimSpace(f.TemplateID) != "" {
				items = append(items, f)
				continue
			}
			unparsed++
			continue
		}
		if m := nucleiTextRE.FindStringSubmatch(line); m != nil {
			items = append(items, nucleiFinding{TemplateID: m[1], Host: m[4], Info: struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			}{Severity: m[3]}})
		}
	}
	if len(items) == 0 && unparsed == 0 && !strings.Contains(strings.ToLower(full), "nuclei") {
		return Extraction{}, false
	}
	severity := map[string]int{}
	templates := map[string]int{}
	for _, f := range items {
		sv := strings.ToLower(strings.TrimSpace(f.Info.Severity))
		if sv == "" {
			sv = "unknown"
		}
		severity[sv]++
		templates[f.TemplateID]++
	}
	shown := items
	if len(shown) > maxSummaryItems {
		shown = shown[:maxSummaryItems]
	}
	return Extraction{Status: extractionStatus(unparsed > 0), Summary: map[string]any{
		"findings":       len(items),
		"unparsed_lines": unparsed,
		"by_severity":    severity,
		"by_template":    topCounts(templates, maxSummaryTemplates),
		"items":          shownNuclei(shown),
	}, UnparsedOutput: unparsed > 0}, true
}

func shownNuclei(items []nucleiFinding) []map[string]string {
	out := make([]map[string]string, 0, len(items))
	for _, f := range items {
		out = append(out, map[string]string{
			"template_id": f.TemplateID, "severity": f.Info.Severity, "name": f.Info.Name,
			"host": f.Host, "matched_at": f.MatchedAt, "matcher": f.MatcherName,
			"extracted": strings.Join(f.Extracted, " | "),
		})
	}
	return out
}

func topCounts(in map[string]int, n int) map[string]int {
	type kv struct {
		k string
		v int
	}
	all := make([]kv, 0, len(in))
	for k, v := range in {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].v > all[j].v })
	if len(all) > n {
		all = all[:n]
	}
	out := make(map[string]int, len(all))
	for _, e := range all {
		out[e.k] = e.v
	}
	return out
}

type dirFinding struct {
	Path     string `json:"path"`
	Status   int    `json:"status"`
	Size     int    `json:"size,omitempty"`
	Redirect string `json:"redirect,omitempty"`
}

type ffufResult struct {
	Input    map[string]string `json:"input"`
	Status   int               `json:"status"`
	Length   int               `json:"length"`
	URL      string            `json:"url"`
	Redirect string            `json:"redirectlocation"`
}

func extractDirectoryEnum(tool, full string) (Extraction, bool) {
	findings := []dirFinding{}
	byStatus := map[string]int{}
	parsedJSON := false
	trimmed := strings.TrimSpace(full)
	if strings.HasPrefix(trimmed, "[") {
		var arr []ffufResult
		if json.Unmarshal([]byte(trimmed), &arr) == nil {
			findings = appendFFUF(findings, arr)
			parsedJSON = true
		}
	} else if strings.HasPrefix(trimmed, "{") {
		var obj struct {
			Results []ffufResult `json:"results"`
		}
		if json.Unmarshal([]byte(trimmed), &obj) == nil {
			findings = appendFFUF(findings, obj.Results)
			parsedJSON = true
		}
	}
	for _, line := range strings.Split(full, "\n") {
		line = strings.TrimSpace(line)
		switch tool {
		case "ffuf":
			if m := ffufTextRE.FindStringSubmatch(line); m != nil {
				status, _ := strconv.Atoi(m[2])
				size, _ := strconv.Atoi(m[3])
				findings = append(findings, dirFinding{Path: m[1], Status: status, Size: size})
			}
		case "gobuster":
			if m := gobusterTextRE.FindStringSubmatch(line); m != nil {
				status, _ := strconv.Atoi(m[2])
				size, _ := strconv.Atoi(m[3])
				redirect := ""
				if i := strings.Index(line, "-->"); i >= 0 {
					redirect = strings.TrimSpace(line[i+3:])
				}
				findings = append(findings, dirFinding{Path: m[1], Status: status, Size: size, Redirect: redirect})
			}
		case "dirsearch", "dirb":
			if m := dirsearchTextRE.FindStringSubmatch(line); m != nil {
				status, _ := strconv.Atoi(m[1])
				redirect := ""
				if i := strings.Index(line, "->"); i >= 0 {
					redirect = strings.TrimSpace(line[i+2:])
				}
				findings = append(findings, dirFinding{Path: m[3], Status: status, Redirect: redirect})
			}
		case "feroxbuster":
			if m := feroxTextRE.FindStringSubmatch(line); m != nil {
				status, _ := strconv.Atoi(m[1])
				findings = append(findings, dirFinding{Path: m[2], Status: status})
			}
		}
	}
	filtered := make([]dirFinding, 0, len(findings))
	for _, f := range findings {
		if f.Status == 404 || f.Status == 0 {
			continue
		}
		filtered = append(filtered, f)
		byStatus[strconv.Itoa(f.Status)]++
	}
	lowerFull := strings.ToLower(full)
	finished := parsedJSON || strings.Contains(lowerFull, "completed") || strings.Contains(lowerFull, "finished")
	if len(filtered) == 0 && !finished {
		return Extraction{}, false
	}
	if len(filtered) > maxSummaryItems {
		filtered = filtered[:maxSummaryItems]
	}
	return Extraction{Status: extractionStatus(!finished && len(filtered) > 0), Summary: map[string]any{
		"findings": len(findings), "interesting": len(filtered), "by_status": byStatus, "items": filtered,
	}}, true
}

func appendFFUF(out []dirFinding, results []ffufResult) []dirFinding {
	for _, r := range results {
		path := r.URL
		if path == "" {
			parts := make([]string, 0, len(r.Input))
			for _, v := range r.Input {
				parts = append(parts, v)
			}
			path = strings.Join(parts, "/")
		}
		out = append(out, dirFinding{Path: path, Status: r.Status, Size: r.Length, Redirect: r.Redirect})
	}
	return out
}

func extractWeb(full string) (Extraction, bool) {
	var obj map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(full)), &obj) != nil {
		return Extraction{}, false
	}
	text, _ := obj["text"].(string)
	status := obj["status"]
	if text == "" && status == nil {
		return Extraction{}, false
	}
	preview := strings.Join(strings.Fields(text), " ")
	if len([]rune(preview)) > webPreviewRunes {
		preview = string([]rune(preview)[:webPreviewRunes]) + "…"
	}
	summary := map[string]any{
		"status":       status,
		"content_type": obj["content_type"],
		"text_bytes":   len(text),
		"preview":      preview,
	}
	if m := titleRE.FindStringSubmatch(text); m != nil {
		summary["title"] = strings.TrimSpace(m[1])
	}
	return Extraction{Status: "completed", Summary: summary}, true
}

func extractURLList(full string) (Extraction, bool) {
	var urls []string
	for _, line := range strings.Split(full, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
			urls = append(urls, line)
		}
	}
	if len(urls) == 0 {
		return Extraction{}, false
	}
	sample := urls
	if len(sample) > maxSummaryItems {
		sample = sample[:maxSummaryItems]
	}
	return Extraction{Status: "completed", Summary: map[string]any{
		"urls": len(urls), "sample": sample,
	}}, true
}
