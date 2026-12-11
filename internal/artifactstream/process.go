package artifactstream

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"veritysec/internal/database"

	"go.uber.org/zap"
)

// ProcessorVersion is recorded with every run so a newer parser can reprocess an
// artifact without ambiguity about which version produced a result.
const ProcessorVersion = "1"

// ProcessingResult is what a parser may extract. It deliberately holds schema,
// counts and names rather than raw records: a db_dump or credential_dump stays
// in artifact storage and only these derived observations are queryable.
type ProcessingResult struct {
	Summary     string           `json:"summary"`
	Facts       []ProcessingFact `json:"facts,omitempty"`
	Bounded     bool             `json:"bounded"`
	BytesRead   int64            `json:"bytes_read"`
	Format      string           `json:"format"`
	Sensitivity string           `json:"sensitivity"`
	Note        string           `json:"note,omitempty"`
}

// ProcessingFact is one provenance-linked observation such as a discovered
// table, column set or record count.
type ProcessingFact struct {
	Type   string `json:"type"`
	Name   string `json:"name"`
	Count  int64  `json:"count,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// processorFor maps a detected format to the parser identity, or "" when the
// format has no text parser yet (binary, archive, pcap).
func processorFor(format string) string {
	switch format {
	case "json", "jsonl", "csv", "tsv", "sql", "xml", "html", "text":
		return "format." + format
	}
	return ""
}

// ProcessPending claims and runs pending parser jobs. It returns processed and
// failed counts; the first infrastructure error is returned but individual
// parser failures are recorded on their rows.
func (s *Store) ProcessPending(ctx context.Context, limit int) (processed, failed int, err error) {
	if s == nil || s.db == nil {
		return 0, 0, nil
	}
	rows, err := s.db.ClaimPendingEnvironmentArtifactProcessing(limit)
	if err != nil {
		return 0, 0, err
	}
	for _, p := range rows {
		if ctx != nil {
			select {
			case <-ctx.Done():
				return processed, failed, ctx.Err()
			default:
			}
		}
		a, gerr := s.db.GetEnvironmentArtifactByID(p.ArtifactID)
		if gerr != nil {
			_ = s.db.FinishEnvironmentArtifactProcessing(p.ID, database.EnvironmentArtifactProcessingFailed, "", "artifact is no longer available: "+gerr.Error())
			failed++
			continue
		}
		if a.State != database.EnvironmentArtifactComplete && a.State != database.EnvironmentArtifactPartial {
			_ = s.db.FinishEnvironmentArtifactProcessing(p.ID, database.EnvironmentArtifactProcessingFailed, "", "artifact is still being captured")
			failed++
			continue
		}
		result, perr := s.parseArtifact(a)
		if perr != nil {
			_ = s.db.FinishEnvironmentArtifactProcessing(p.ID, database.EnvironmentArtifactProcessingFailed, "", perr.Error())
			failed++
			continue
		}
		body, merr := json.Marshal(result)
		if merr != nil {
			_ = s.db.FinishEnvironmentArtifactProcessing(p.ID, database.EnvironmentArtifactProcessingFailed, "", "encode result: "+merr.Error())
			failed++
			continue
		}
		if len(body) > 32<<10 {
			body = body[:0]
			result.Facts = result.Facts[:min(128, len(result.Facts))]
			result.Note = strings.TrimSpace(result.Note + " result truncated to the processing budget")
			body, _ = json.Marshal(result)
		}
		if ferr := s.db.FinishEnvironmentArtifactProcessing(p.ID, database.EnvironmentArtifactProcessingDone, string(body), ""); ferr != nil {
			failed++
			continue
		}
		processed++
	}
	return processed, failed, nil
}

// RunProcessor polls for pending parser jobs until ctx is cancelled.
func (s *Store) RunProcessor(ctx context.Context) {
	if s == nil || s.db == nil {
		return
	}
	if n, err := s.db.ResetRunningEnvironmentArtifactProcessing(); err != nil && s.logger != nil {
		s.logger.Warn("artifact processing: reset interrupted runs failed", zap.Error(err))
	} else if n > 0 && s.logger != nil {
		s.logger.Info("artifact processing: retrying interrupted parser runs", zap.Int("count", n))
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		processed, failed, err := s.ProcessPending(ctx, 5)
		if err != nil && !errors.Is(err, context.Canceled) && s.logger != nil {
			s.logger.Warn("artifact processing: claim failed", zap.Error(err))
		}
		if (processed > 0 || failed > 0) && s.logger != nil {
			s.logger.Info("artifact processing: batch finished", zap.Int("processed", processed), zap.Int("failed", failed))
		}
	}
}

func (s *Store) parseArtifact(a *database.EnvironmentArtifact) (ProcessingResult, error) {
	res := ProcessingResult{Format: a.Format, Sensitivity: a.Sensitivity}
	content, err := s.Open(a)
	if err != nil {
		return res, fmt.Errorf("open artifact content: %w", err)
	}
	defer content.Close()
	data, readErr := io.ReadAll(io.LimitReader(content, s.cfg.ProcessMaxBytes))
	if readErr != nil {
		return res, fmt.Errorf("read artifact content: %w", readErr)
	}
	res.BytesRead = int64(len(data))
	res.Bounded = a.SizeBytes > int64(len(data)) || a.Truncated
	switch a.Format {
	case "json":
		return parseJSON(res, data)
	case "jsonl":
		return parseJSONL(res, data)
	case "csv", "tsv":
		return parseCSV(res, data, a.Format == "tsv")
	case "sql":
		return parseSQL(res, data)
	case "xml", "html":
		return parseXML(res, data)
	default:
		return parseText(res, data)
	}
}

func parseJSON(res ProcessingResult, data []byte) (ProcessingResult, error) {
	var v any
	dec := json.NewDecoder(strings.NewReader(string(data)))
	if err := dec.Decode(&v); err != nil {
		res.Summary = "JSON document (bounded preview; the document did not parse completely)"
		res.Note = err.Error()
		res.Facts = []ProcessingFact{{Type: "json_parse", Name: "incomplete", Detail: "bounded or malformed"}}
		return res, nil
	}
	switch t := v.(type) {
	case map[string]any:
		res.Summary = fmt.Sprintf("JSON object with %d top-level keys", len(t))
		for k := range t {
			if len(res.Facts) >= 128 {
				break
			}
			res.Facts = append(res.Facts, ProcessingFact{Type: "json_key", Name: k})
		}
		sortFacts(res.Facts)
	case []any:
		res.Summary = fmt.Sprintf("JSON array with %d elements", len(t))
		if len(t) > 0 {
			if obj, ok := t[0].(map[string]any); ok {
				res.Note = "elements are objects; keys describe the first element"
				for k := range obj {
					if len(res.Facts) >= 128 {
						break
					}
					res.Facts = append(res.Facts, ProcessingFact{Type: "json_element_key", Name: k})
				}
				sortFacts(res.Facts)
			}
		}
	default:
		res.Summary = "JSON scalar document"
	}
	return res, nil
}

func parseJSONL(res ProcessingResult, data []byte) (ProcessingResult, error) {
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	count := 0
	keys := map[string]struct{}{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		count++
		if len(keys) < 64 {
			var obj map[string]any
			if json.Unmarshal([]byte(line), &obj) == nil {
				for k := range obj {
					keys[k] = struct{}{}
				}
			}
		}
	}
	res.Summary = fmt.Sprintf("JSON Lines with %d records", count)
	if res.Bounded {
		res.Note = "record count covers the processed prefix only"
	}
	for k := range keys {
		res.Facts = append(res.Facts, ProcessingFact{Type: "jsonl_key", Name: k})
	}
	sortFacts(res.Facts)
	return res, nil
}

func parseCSV(res ProcessingResult, data []byte, tsv bool) (ProcessingResult, error) {
	comma := ','
	if tsv {
		comma = '\t'
	}
	r := csv.NewReader(strings.NewReader(string(data)))
	r.Comma = comma
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	header, err := r.Read()
	if err != nil {
		res.Summary = "CSV document without a readable header"
		res.Note = err.Error()
		return res, nil
	}
	res.Summary = fmt.Sprintf("Tabular data with %d columns", len(header))
	for _, h := range header {
		if len(res.Facts) >= 128 {
			break
		}
		res.Facts = append(res.Facts, ProcessingFact{Type: "column", Name: strings.TrimSpace(h)})
	}
	rows := 0
	for {
		rec, rerr := r.Read()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			res.Note = "stopped reading rows: " + rerr.Error()
			break
		}
		if len(rec) == 0 {
			continue
		}
		rows++
		if rows >= 1_000_000 {
			res.Bounded = true
			break
		}
	}
	res.Facts = append(res.Facts, ProcessingFact{Type: "row_count", Name: "rows", Count: int64(rows)})
	if res.Bounded {
		res.Note = strings.TrimSpace(res.Note + " row count is a prefix")
	}
	return res, nil
}

var sqlTableRe = regexp.MustCompile(`(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?[` + "`" + `"\[]?([\w$.]+)`)
var sqlInsertRe = regexp.MustCompile(`(?i)insert\s+into\s+[` + "`" + `"\[]?([\w$.]+)`)

func parseSQL(res ProcessingResult, data []byte) (ProcessingResult, error) {
	text := string(data)
	tables := map[string]struct{}{}
	for _, m := range sqlTableRe.FindAllStringSubmatch(text, -1) {
		tables[strings.Trim(m[1], "`\"[]")] = struct{}{}
	}
	inserts := sqlInsertRe.FindAllStringSubmatch(text, -1)
	insertTables := map[string]struct{}{}
	for _, m := range inserts {
		insertTables[strings.Trim(m[1], "`\"[]")] = struct{}{}
	}
	dialect := "sql"
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "auto_increment"), strings.Contains(lower, "insert into"):
		dialect = "mysql"
	case strings.Contains(lower, "nextval"), strings.Contains(lower, "setval"), strings.Contains(lower, "public."):
		dialect = "postgresql"
	}
	res.Summary = fmt.Sprintf("SQL %s script with %d table definitions and %d insert statements", dialect, len(tables), len(inserts))
	if res.Bounded {
		res.Note = "counts cover the processed prefix only"
	}
	for t := range tables {
		res.Facts = append(res.Facts, ProcessingFact{Type: "db_table", Name: t, Detail: "declared"})
	}
	for t := range insertTables {
		if _, ok := tables[t]; ok {
			continue
		}
		res.Facts = append(res.Facts, ProcessingFact{Type: "db_table", Name: t, Detail: "referenced by insert"})
	}
	sortFacts(res.Facts)
	return res, nil
}

func parseXML(res ProcessingResult, data []byte) (ProcessingResult, error) {
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	root := ""
	elements := map[string]struct{}{}
	depth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			res.Note = "document did not parse completely: " + err.Error()
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				root = t.Name.Local
			}
			if depth <= 2 && len(elements) < 128 {
				elements[t.Name.Local] = struct{}{}
			}
			depth++
		case xml.EndElement:
			if depth > 0 {
				depth--
			}
		}
	}
	res.Summary = fmt.Sprintf("Markup document rooted at <%s> with %d distinct element names in the first levels", root, len(elements))
	res.Facts = append(res.Facts, ProcessingFact{Type: "xml_root", Name: root})
	for e := range elements {
		if e == root {
			continue
		}
		res.Facts = append(res.Facts, ProcessingFact{Type: "xml_element", Name: e})
	}
	sortFacts(res.Facts)
	return res, nil
}

func parseText(res ProcessingResult, data []byte) (ProcessingResult, error) {
	text := string(data)
	lines := strings.Count(text, "\n")
	if len(text) > 0 && !strings.HasSuffix(text, "\n") {
		lines++
	}
	res.Summary = fmt.Sprintf("Text output with %d lines (bounded to the processing budget)", lines)
	if res.Bounded {
		res.Note = "line count covers the processed prefix only"
	}
	return res, nil
}

// sortFacts keeps derived observations stable for tests and display.
func sortFacts(facts []ProcessingFact) {
	sort.Slice(facts, func(i, j int) bool {
		if facts[i].Type != facts[j].Type {
			return facts[i].Type < facts[j].Type
		}
		return facts[i].Name < facts[j].Name
	})
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
