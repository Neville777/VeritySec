package tooloutput

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractNmapSummarizesPortsAndPreservesRaw(t *testing.T) {
	full := `Starting Nmap 7.93 ( https://nmap.org ) at 2026-12-06 09:46 UTC
Nmap scan report for 62.12.115.253
Host is up (0.012s latency).
Not shown: 997 filtered tcp ports (no-response)
PORT     STATE SERVICE  VERSION
22/tcp   open  ssh      OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 (Ubuntu Linux; protocol 2.0)
80/tcp   open  http     nginx 1.18.0 (Ubuntu)
443/tcp  open  ssl/http nginx 1.18.0 (Ubuntu)
|_http-title: Welcome to nginx!
OS details: Linux 4.15 - 5.8
Nmap done: 1 IP address (1 host up) scanned in 120.00 seconds
` + strings.Repeat("Not shown: 1 filtered tcp port (no-response)\n", 60)
	ex, ok := Extract("nmap", full)
	if !ok {
		t.Fatal("nmap output was not recognized")
	}
	ports, _ := ex.Summary["open_ports"].([]nmapPort)
	if len(ports) != 3 || ports[0].Port != 22 || ports[2].Service != "ssl/http" {
		t.Fatalf("ports = %+v", ports)
	}
	if ex.Summary["services_identified"] != 3 || ex.Summary["hosts_up"] != 1 {
		t.Fatalf("summary = %+v", ex.Summary)
	}
	if ex.Summary["script_output_lines"] != 1 {
		t.Fatalf("script lines = %v", ex.Summary["script_output_lines"])
	}

	out := SummarizeOrBound("nmap", full, 4096, SpillOpts{RootDir: t.TempDir(), ConversationID: "c", ExecutionID: "exec-nmap"})
	if !strings.Contains(out, "<result-summary>") || !strings.Contains(out, "<persisted-output>") {
		t.Fatalf("summary envelope missing: %s", out)
	}
	path := extractPathFromNotice(out)
	data, err := os.ReadFile(path)
	if err != nil || string(data) != full {
		t.Fatalf("raw artifact mismatch: %v", err)
	}
}

func TestExtractNucleiJSONL(t *testing.T) {
	full := `{"template-id":"CVE-2021-1234","host":"https://example.test","matched-at":"https://example.test/a","matcher-name":"body","info":{"name":"Example bug","severity":"high"}}
{"template-id":"tech-detect","host":"https://example.test","matched-at":"https://example.test","info":{"name":"Nginx","severity":"info"}}
`
	ex, ok := Extract("nuclei", full)
	if !ok {
		t.Fatal("nuclei output was not recognized")
	}
	if ex.Summary["findings"] != 2 {
		t.Fatalf("findings = %v", ex.Summary["findings"])
	}
	sev, _ := ex.Summary["by_severity"].(map[string]int)
	if sev["high"] != 1 || sev["info"] != 1 {
		t.Fatalf("severity = %+v", sev)
	}
}

func TestTruncatedOutputsAreMarkedPartial(t *testing.T) {
	nmap := "Nmap scan report for 10.0.0.1\n22/tcp open ssh OpenSSH 8.2\n"
	ex, ok := Extract("nmap", nmap)
	if !ok || ex.Status != "partial" || !ex.UnparsedOutput {
		t.Fatalf("truncated nmap = %+v ok=%v", ex, ok)
	}

	nuclei := `{"template-id":"x","info":{"severity":"high"` + "\n"
	ex, ok = Extract("nuclei", nuclei)
	if !ok || ex.Status != "partial" || !ex.UnparsedOutput {
		t.Fatalf("truncated nuclei = %+v ok=%v", ex, ok)
	}

	dir := "200 -  123B - /admin/\n301 -   10B - /old -> /new\n"
	ex, ok = Extract("dirsearch", dir)
	if !ok || ex.Status != "partial" {
		t.Fatalf("truncated dirsearch = %+v ok=%v", ex, ok)
	}

	complete := dir + "Task Completed\n"
	ex, ok = Extract("dirsearch", complete)
	if !ok || ex.Status != "completed" || ex.UnparsedOutput {
		t.Fatalf("complete dirsearch = %+v ok=%v", ex, ok)
	}
}

func TestFFUFRedirectIsPreserved(t *testing.T) {
	full := `[{"input":{"FUZZ":"old"},"status":301,"length":0,"url":"https://example.test/old","redirectlocation":"/new"}]`
	ex, ok := Extract("ffuf", full)
	if !ok || ex.Summary["interesting"] != 1 {
		t.Fatalf("ffuf summary = %+v ok=%v", ex.Summary, ok)
	}
	items, _ := ex.Summary["items"].([]dirFinding)
	if len(items) != 1 || items[0].Redirect != "/new" {
		t.Fatalf("redirect = %+v", items)
	}
}

func TestMalformedWebJSONFallsBack(t *testing.T) {
	if _, ok := Extract("web_fetch", `{"status":200,"text":"`+strings.Repeat("x", 2000)); ok {
		t.Fatal("truncated JSON should not be presented as a complete summary")
	}
}

func TestPartialSummaryEnvelopeMarksUnparsedOutput(t *testing.T) {
	truncated := `Nmap scan report for 10.0.0.1
22/tcp open ssh OpenSSH 8.2
` + strings.Repeat("Not shown: 1 filtered tcp port (no-response)\n", 60)
	out := SummarizeOrBound("nmap", truncated, 8192, SpillOpts{RootDir: t.TempDir(), ExecutionID: "exec-partial"})
	if !strings.Contains(out, `"status":"partial"`) || !strings.Contains(out, `"unparsed_output":true`) {
		t.Fatalf("partial summary not marked: %s", out[:400])
	}
}

func TestExtractDirectoryEnumJSONAndText(t *testing.T) {
	ffuf := `[{"input":{"FUZZ":"admin"},"status":200,"length":123,"url":"https://example.test/admin"},{"input":{"FUZZ":"missing"},"status":404,"length":9,"url":"https://example.test/missing"}]`
	ex, ok := Extract("ffuf", ffuf)
	if !ok || ex.Summary["interesting"] != 1 {
		t.Fatalf("ffuf summary = %+v ok=%v", ex.Summary, ok)
	}

	dirsearch := "200 -  123B - /admin/\n404 -   10B - /missing\n"
	ex, ok = Extract("dirsearch", dirsearch)
	if !ok || ex.Summary["interesting"] != 1 {
		t.Fatalf("dirsearch summary = %+v ok=%v", ex.Summary, ok)
	}
}

func TestExtractWebFetchJSON(t *testing.T) {
	full := `{"status":200,"text":"<html><head><title>Example Domain</title></head><body>` + strings.Repeat("hello ", 400) + `</body></html>"}`
	ex, ok := Extract("web_fetch", full)
	if !ok || ex.Summary["status"] != float64(200) {
		t.Fatalf("web summary = %+v ok=%v", ex.Summary, ok)
	}
	if ex.Summary["title"] != "Example Domain" {
		t.Fatalf("title = %v", ex.Summary["title"])
	}
}

func TestUnknownToolFallsBackToSpillNotice(t *testing.T) {
	full := strings.Repeat("plain unstructured output\n", 200)
	out := SummarizeOrBound("unknown-tool", full, 512, SpillOpts{RootDir: t.TempDir(), ExecutionID: "exec-x"})
	if strings.Contains(out, "<result-summary>") {
		t.Fatalf("unexpected summary: %s", out[:200])
	}
	if !strings.Contains(out, "<persisted-output>") {
		t.Fatalf("expected spill notice: %s", out[:200])
	}
}

func extractPathFromNotice(notice string) string {
	const marker = "saved to: "
	i := strings.Index(notice, marker)
	if i < 0 {
		return ""
	}
	rest := notice[i+len(marker):]
	if j := strings.IndexAny(rest, "\r\n<"); j >= 0 {
		rest = rest[:j]
	}
	return strings.TrimSpace(rest)
}

func TestSummarizeOrBoundKeepsSmallRecognizedOutputSmall(t *testing.T) {
	full := "22/tcp open ssh OpenSSH 8.2\n"
	out := SummarizeOrBound("nmap", full, 4096, SpillOpts{RootDir: t.TempDir()})
	if out != full {
		t.Fatalf("small output changed: %q", out)
	}
}

func TestSummarizeArtifactDoesNotRewriteRaw(t *testing.T) {
	full := `Nmap scan report for 10.0.0.1
Host is up.
22/tcp open ssh OpenSSH 8.2
Nmap done: 1 IP address (1 host up) scanned in 1.00 seconds
` + strings.Repeat("Not shown: 1 filtered tcp port (no-response)\n", 60)
	path := filepath.Join(t.TempDir(), "raw.txt")
	if err := os.WriteFile(path, []byte(full), 0o600); err != nil {
		t.Fatal(err)
	}
	summary, ok := SummarizeArtifact("nmap", path, 4096, SpillOpts{ExecutionID: "exec-1"})
	if !ok || !strings.Contains(summary, "<result-summary>") || !strings.Contains(summary, path) {
		t.Fatalf("summary = %q ok=%v", summary, ok)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != full {
		t.Fatalf("raw artifact was rewritten")
	}
}
