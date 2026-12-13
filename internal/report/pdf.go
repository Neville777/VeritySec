package report

import (
	"encoding/base64"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"veritysec/internal/database"
)

const PDFMIME = "application/pdf"

type LinkedEvidence struct {
	Title      string
	ID         string
	Kind       string
	Origin     string
	SourceTool string
	Stage      string
	Size       string
	SHA256     string
	Collected  string
	Content    string
}

type VulnPDFInput struct {
	Vuln     *database.Vulnerability
	Username string
	LogoPath string
	Evidence []LinkedEvidence
}

func VulnerabilityPDF(input VulnPDFInput) ([]byte, error) {
	v := input.Vuln
	now := time.Now()
	logoDataURI := ""
	if input.LogoPath != "" {
		if data, err := os.ReadFile(input.LogoPath); err == nil {
			logoDataURI = "data:image/png;base64," + base64.StdEncoding.EncodeToString(data)
		}
	}

	dir, err := os.MkdirTemp("", "veritysec-pdf-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(dir)

	bodyHTML := buildBodyHTML(v, input.Username, logoDataURI, now, input.Evidence)
	bodyPath := filepath.Join(dir, "report.html")
	pdfPath := filepath.Join(dir, "report.pdf")

	if err := os.WriteFile(bodyPath, []byte(bodyHTML), 0600); err != nil {
		return nil, fmt.Errorf("write body: %w", err)
	}

	// Pass 1: render with small page height to measure content length.
	// Each mini-page is 50mm tall; counting them gives content height ±50mm.
	probePath := filepath.Join(dir, "probe.pdf")
	probe := exec.Command("wkhtmltopdf",
		"--quiet",
		"--page-width", "210mm",
		"--page-height", "50mm",
		"--margin-top", "0",
		"--margin-bottom", "0",
		"--margin-left", "0",
		"--margin-right", "0",
		"--encoding", "utf-8",
		"--enable-local-file-access",
		"--disable-smart-shrinking",
		bodyPath, probePath,
	)
	if out, err := probe.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("wkhtmltopdf probe: %s: %w", string(out), err)
	}
	probeData, err := os.ReadFile(probePath)
	if err != nil {
		return nil, fmt.Errorf("read probe pdf: %w", err)
	}
	pages := countPDFPages(probeData)
	if pages < 1 {
		pages = 1
	}
	heightMM := pages*50 + 20 // content height + 20mm bottom padding

	// Pass 2: render single page at the measured height.
	cmd := exec.Command("wkhtmltopdf",
		"--quiet",
		"--page-width", "210mm",
		"--page-height", fmt.Sprintf("%dmm", heightMM),
		"--margin-top", "0",
		"--margin-bottom", "0",
		"--margin-left", "0",
		"--margin-right", "0",
		"--encoding", "utf-8",
		"--enable-local-file-access",
		"--disable-smart-shrinking",
		bodyPath, pdfPath,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("wkhtmltopdf: %s: %w", string(out), err)
	}

	data, err := os.ReadFile(pdfPath)
	if err != nil {
		return nil, fmt.Errorf("read pdf: %w", err)
	}
	return data, nil
}

func countPDFPages(data []byte) int {
	count := 0
	needle := []byte("/Type /Page")
	pagesNeedle := []byte("/Type /Pages")
	for i := 0; i < len(data)-len(pagesNeedle); i++ {
		if data[i] == '/' && string(data[i:i+len(needle)]) == string(needle) {
			// Make sure it's "/Type /Page" not "/Type /Pages"
			end := i + len(needle)
			if end < len(data) && data[end] == 's' {
				continue
			}
			count++
		}
	}
	return count
}



func buildBodyHTML(v *database.Vulnerability, username, logoDataURI string, now time.Time, evidence []LinkedEvidence) string {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>` + html.EscapeString(v.Title) + `</title>
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  font-family: 'Segoe UI', 'Helvetica Neue', Arial, sans-serif;
  color: #1a1a2e;
  line-height: 1.6;
  font-size: 10.5px;
  position: relative;
  padding: 28px 36px;
}

/* Watermark */
.watermark {
  position: fixed;
  top: 50%;
  left: 50%;
  transform: translate(-50%, -50%) rotate(-40deg);
  font-size: 80px;
  font-weight: 800;
  color: rgba(0, 0, 0, 0.025);
  letter-spacing: 14px;
  text-transform: uppercase;
  pointer-events: none;
  z-index: 0;
  white-space: nowrap;
}

/* Cover / title area */
.cover {
  margin-bottom: 24px;
  padding-bottom: 16px;
  border-bottom: 1px solid #e2e8f0;
}
.cover-meta {
  font-size: 8.5px;
  color: #64748b;
  margin-bottom: 14px;
  line-height: 1.5;
}
.cover h1 {
  font-size: 22px;
  font-weight: 700;
  color: #0f172a;
  line-height: 1.3;
  margin-bottom: 10px;
}
.badge-row { margin-bottom: 6px; }
.badge {
  display: inline-block;
  padding: 3px 10px;
  border-radius: 4px;
  font-size: 9px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  margin-right: 4px;
}
.badge-critical { background: #dc2626; color: #fff; }
.badge-high { background: #ea580c; color: #fff; }
.badge-medium { background: #d97706; color: #fff; }
.badge-low { background: #2563eb; color: #fff; }
.badge-info { background: #64748b; color: #fff; }
.badge-status { background: #e2e8f0; color: #334155; }
.badge-confidence { background: #dbeafe; color: #1e40af; }

/* Info table */
.info-table {
  width: 100%;
  border-collapse: collapse;
  background: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 6px;
  margin-bottom: 20px;
  font-size: 10px;
}
.info-table td {
  padding: 5px 12px;
  border-bottom: 1px solid #f1f5f9;
  vertical-align: top;
}
.info-table td:first-child {
  font-weight: 600;
  color: #64748b;
  text-transform: uppercase;
  font-size: 8.5px;
  letter-spacing: 0.4px;
  width: 130px;
  white-space: nowrap;
}
.info-table td:last-child {
  color: #334155;
  word-break: break-word;
}

/* Footer */
.report-footer {
  margin-top: 30px;
  padding-top: 10px;
  border-top: 1px solid #e2e8f0;
  display: table;
  width: 100%;
  font-size: 7.5px;
  color: #94a3b8;
}
.report-footer-l { display: table-cell; vertical-align: middle; }
.report-footer-r { display: table-cell; vertical-align: middle; text-align: right; }

/* Sections */
.section {
  margin-bottom: 18px;
}
.section-heading {
  font-size: 13px;
  font-weight: 700;
  color: #0f172a;
  border-left: 4px solid #0d9488;
  padding-left: 10px;
  margin-bottom: 8px;
}
.section-body {
  font-size: 10.5px;
  color: #334155;
  padding-left: 14px;
}
.section-body p { margin-bottom: 8px; }

/* Evidence code blocks */
pre {
  font-family: 'Consolas', 'Monaco', 'Courier New', monospace;
  font-size: 9px;
  background: #1e293b;
  color: #e2e8f0;
  padding: 12px 14px;
  border-radius: 5px;
  white-space: pre-wrap;
  word-wrap: break-word;
  line-height: 1.55;
  margin: 8px 0;
}
code {
  font-family: 'Consolas', 'Monaco', 'Courier New', monospace;
  background: #f1f5f9;
  padding: 1px 4px;
  border-radius: 3px;
  color: #0f172a;
  font-size: 9.5px;
}
</style>
</head><body>
<div class="watermark">CONFIDENTIAL</div>
`)

	// Cover block
	b.WriteString(`<div class="cover">`)
	b.WriteString(`<div style="display:table;width:100%;margin-bottom:12px;"><div style="display:table-cell;vertical-align:middle;">`)
	if logoDataURI != "" {
		b.WriteString(`<img src="` + logoDataURI + `" style="height:40px;" alt="VeritySec">`)
	} else {
		b.WriteString(`<span style="font-size:18px;font-weight:700;color:#0d9488;">VeritySec</span>`)
	}
	b.WriteString(`</div><div style="display:table-cell;vertical-align:middle;text-align:right;">`)
	b.WriteString(`<div class="cover-meta">`)
	b.WriteString(`VULNERABILITY REPORT<br>`)
	b.WriteString(`Generated: ` + now.Format("02 Jan 2006, 15:04 MST") + `<br>`)
	if username != "" {
		b.WriteString(`Analyst: ` + html.EscapeString(username) + `<br>`)
	}
	b.WriteString(`Report ID: ` + html.EscapeString(v.ID))
	b.WriteString(`</div></div></div>`)
	b.WriteString(`<h1>` + html.EscapeString(v.Title) + `</h1>`)
	b.WriteString(`<div class="badge-row">`)
	b.WriteString(`<span class="badge badge-` + html.EscapeString(v.Severity) + `">` + html.EscapeString(strings.ToUpper(v.Severity)) + `</span>`)
	b.WriteString(`<span class="badge badge-status">` + html.EscapeString(strings.ToUpper(v.Status)) + `</span>`)
	if v.Confidence != "" {
		b.WriteString(`<span class="badge badge-confidence">` + html.EscapeString(v.Confidence) + `</span>`)
	}
	b.WriteString(`</div></div>`)

	// Info table
	b.WriteString(`<table class="info-table">`)
	writeRow := func(label, value string) {
		if value == "" {
			return
		}
		b.WriteString(`<tr><td>` + html.EscapeString(label) + `</td><td>` + html.EscapeString(value) + `</td></tr>`)
	}
	writeRow("Type", v.Type)
	writeRow("Target", v.Target)
	writeRow("Vulnerability ID", v.ID)
	if v.ConversationTag != "" {
		writeRow("Conversation", v.ConversationTag)
	}
	if !v.CreatedAt.IsZero() {
		writeRow("Discovered", v.CreatedAt.Format("02 Jan 2006, 15:04"))
	}
	if !v.UpdatedAt.IsZero() {
		writeRow("Last Updated", v.UpdatedAt.Format("02 Jan 2006, 15:04"))
	}
	if v.SourceStatus != "" {
		writeRow("Source Status", v.SourceStatus)
	}
	b.WriteString(`</table>`)

	// Content sections
	writeSection := func(heading, content string) {
		if content == "" {
			return
		}
		b.WriteString(`<div class="section"><div class="section-heading">` + html.EscapeString(heading) + `</div><div class="section-body">`)
		for _, para := range strings.Split(strings.TrimSpace(content), "\n\n") {
			para = strings.TrimSpace(para)
			if para == "" {
				continue
			}
			lines := strings.Split(para, "\n")
			escaped := make([]string, len(lines))
			for i, l := range lines {
				escaped[i] = html.EscapeString(l)
			}
			b.WriteString(`<p>` + strings.Join(escaped, "<br>") + `</p>`)
		}
		b.WriteString(`</div></div>`)
	}

	writeCodeSection := func(heading, content string) {
		if content == "" {
			return
		}
		b.WriteString(`<div class="section"><div class="section-heading">` + html.EscapeString(heading) + `</div>`)
		b.WriteString(`<pre>` + html.EscapeString(strings.TrimSpace(content)) + `</pre>`)
		b.WriteString(`</div>`)
	}

	writeSection("Description", v.Description)
	writeSection("Preconditions", v.Preconditions)
	writeSection("Reproduction Steps", v.ReproSteps)
	writeCodeSection("Evidence / Proof of Concept", v.Evidence)
	writeSection("Impact", v.Impact)
	writeSection("Remediation", v.Recommendation)
	writeSection("Retest Method", v.RetestNotes)
	if v.RetestLog != "" {
		writeCodeSection("Retest Log", v.RetestLog)
	}

	// Linked evidence artifacts
	if len(evidence) > 0 {
		b.WriteString(`<div class="section"><div class="section-heading">Linked Evidence Artifacts</div><div class="section-body">`)
		b.WriteString(fmt.Sprintf(`<p style="color:#64748b;font-size:9.5px;">%d evidence item(s) collected during assessment.</p>`, len(evidence)))
		b.WriteString(`</div></div>`)

		for i, ev := range evidence {
			if i >= 10 {
				b.WriteString(fmt.Sprintf(`<p style="color:#64748b;font-size:9.5px;padding-left:14px;"><em>... and %d more evidence items</em></p>`, len(evidence)-10))
				break
			}
			b.WriteString(`<div class="section"><div class="section-heading" style="font-size:11px;">` + html.EscapeString(ev.Title) + `</div>`)
			b.WriteString(`<table class="info-table" style="margin-bottom:8px;">`)
			writeRow := func(label, value string) {
				if value == "" {
					return
				}
				b.WriteString(`<tr><td>` + html.EscapeString(label) + `</td><td>` + html.EscapeString(value) + `</td></tr>`)
			}
			writeRow("Evidence ID", ev.ID)
			writeRow("Kind", ev.Kind)
			writeRow("Origin", ev.Origin)
			writeRow("Source Tool", ev.SourceTool)
			writeRow("Stage", ev.Stage)
			writeRow("Size", ev.Size)
			writeRow("SHA-256", ev.SHA256)
			writeRow("Collected", ev.Collected)
			b.WriteString(`</table>`)
			if ev.Content != "" {
				b.WriteString(`<pre>` + html.EscapeString(ev.Content) + `</pre>`)
			}
			b.WriteString(`</div>`)
		}
	}

	// Footer
	b.WriteString(`<div class="report-footer"><div class="report-footer-l">`)
	b.WriteString(`CONFIDENTIAL &mdash; VeritySec Vulnerability Report &mdash; ` + html.EscapeString(v.ID))
	b.WriteString(`</div><div class="report-footer-r">`)
	b.WriteString(`Generated ` + now.Format("02 Jan 2006"))
	b.WriteString(`</div></div>`)

	b.WriteString(`</body></html>`)
	return b.String()
}

// markdownToPDF is kept for engagement reports that still use markdown input.
func markdownToPDF(title, md string) ([]byte, error) {
	htmlBytes := markdownToHTML(title, md)

	dir, err := os.MkdirTemp("", "veritysec-pdf-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(dir)

	htmlPath := filepath.Join(dir, "report.html")
	pdfPath := filepath.Join(dir, "report.pdf")
	if err := os.WriteFile(htmlPath, htmlBytes, 0600); err != nil {
		return nil, fmt.Errorf("write html: %w", err)
	}
	cmd := exec.Command("wkhtmltopdf",
		"--quiet",
		"--page-size", "A4",
		"--margin-top", "15mm",
		"--margin-bottom", "15mm",
		"--margin-left", "15mm",
		"--margin-right", "15mm",
		"--encoding", "utf-8",
		"--enable-local-file-access",
		htmlPath, pdfPath,
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("wkhtmltopdf: %s: %w", string(out), err)
	}
	data, err := os.ReadFile(pdfPath)
	if err != nil {
		return nil, fmt.Errorf("read pdf: %w", err)
	}
	return data, nil
}
