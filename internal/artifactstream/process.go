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
	"strconv"
	"strings"
	"time"

	"veritysec/internal/database"

	"go.uber.org/zap"
)

// ProcessorVersion is recorded with every run and every observation, so a newer
// parser supersedes older results without destroying their history.
const ProcessorVersion = "2"

// maxObservationsPerRun bounds one parser run. A 4 GB dump yields schema, not
// millions of rows; the cap keeps the contract predictable.
const maxObservationsPerRun = 500

// ProcessingResult is what a parser may extract. It deliberately holds schema,
// counts and names rather than raw records: a db_dump or credential_dump stays
// in artifact storage and only these derived observations are queryable.
type ProcessingResult struct {
	Summary      string           `json:"summary"`
	Facts        []ProcessingFact `json:"facts,omitempty"`
	Bounded      bool             `json:"bounded"`
	BytesRead    int64            `json:"bytes_read"`
	Format       string           `json:"format"`
	Sensitivity  string           `json:"sensitivity"`
	Observations int              `json:"observations"`
	Note         string           `json:"note,omitempty"`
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

func formatFromProcessor(processor string) string {
	return strings.TrimPrefix(strings.TrimSpace(processor), "format.")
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
		format := formatFromProcessor(p.Processor)
		if processorFor(format) == "" {
			format = a.Format
		}
		// Evidence validation before interpretation: never derive observations
		// from bytes that no longer match the recorded hash and size.
		if a.SHA256 != "" {
			content, sha, size, verr := s.Verify(a)
			if content != nil {
				_ = content.Close()
			}
			if verr != nil {
				_ = s.db.FinishEnvironmentArtifactProcessing(p.ID, database.EnvironmentArtifactProcessingFailed, "", "artifact integrity check failed: "+verr.Error())
				failed++
				continue
			}
			if sha != a.SHA256 || size != a.SizeBytes {
				_ = s.db.FinishEnvironmentArtifactProcessing(p.ID, database.EnvironmentArtifactProcessingFailed, "", "artifact integrity check failed: content no longer matches the recorded hash")
				failed++
				continue
			}
		}
		res, candidates, perr := s.parseArtifact(a, format)
		if perr != nil {
			_ = s.db.FinishEnvironmentArtifactProcessing(p.ID, database.EnvironmentArtifactProcessingFailed, "", perr.Error())
			failed++
			continue
		}
		candidates = validateCandidates(candidates)
		inserted, ierr := s.db.InsertArtifactObservations(a.EnvironmentID, a.ID, a.ExecutionID, p.Processor, p.ProcessorVersion, candidates)
		if ierr != nil {
			_ = s.db.FinishEnvironmentArtifactProcessing(p.ID, database.EnvironmentArtifactProcessingFailed, "", "record observations: "+ierr.Error())
			failed++
			continue
		}
		if latest, lerr := s.db.LatestObservationParserVersion(a.ID, p.Processor); lerr == nil && versionAtLeast(p.ProcessorVersion, latest) {
			_, _ = s.db.SupersedeArtifactObservations(a.ID, p.Processor, p.ProcessorVersion)
		}
		res.Observations = inserted
		body, merr := json.Marshal(res)
		if merr != nil {
			_ = s.db.FinishEnvironmentArtifactProcessing(p.ID, database.EnvironmentArtifactProcessingFailed, "", "encode result: "+merr.Error())
			failed++
			continue
		}
		if len(body) > 32<<10 {
			result := res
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

// validateCandidates is the deterministic validation stage: drop incomplete
// candidates, deduplicate, assign defaults and cap the run.
func validateCandidates(in []database.NewEnvironmentObservation) []database.NewEnvironmentObservation {
	seen := map[string]struct{}{}
	out := make([]database.NewEnvironmentObservation, 0, len(in))
	for _, o := range in {
		o.Subject = strings.TrimSpace(o.Subject)
		o.Predicate = strings.TrimSpace(o.Predicate)
		if o.Subject == "" || o.Predicate == "" {
			continue
		}
		key := o.Type + "|" + o.Subject + "|" + o.Predicate + "|" + o.Object
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if o.EpistemicState == "" {
			o.EpistemicState = database.EpistemicObserved
		}
		if o.Confidence <= 0 {
			o.Confidence = 0.8
		}
		out = append(out, o)
		if len(out) >= maxObservationsPerRun {
			break
		}
	}
	return out
}

// versionAtLeast compares numeric parser versions ("2" >= "10" is false);
// non-numeric versions fall back to lexical comparison.
func versionAtLeast(a, b string) bool {
	b = strings.TrimSpace(b)
	if b == "" {
		return true
	}
	ai, aerr := strconv.Atoi(strings.TrimSpace(a))
	bi, berr := strconv.Atoi(b)
	if aerr == nil && berr == nil {
		return ai >= bi
	}
	return strings.TrimSpace(a) >= b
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

func (s *Store) parseArtifact(a *database.EnvironmentArtifact, format string) (ProcessingResult, []database.NewEnvironmentObservation, error) {
	res := ProcessingResult{Format: format, Sensitivity: a.Sensitivity}
	content, err := s.Open(a)
	if err != nil {
		return res, nil, fmt.Errorf("open artifact content: %w", err)
	}
	defer content.Close()
	data, readErr := io.ReadAll(io.LimitReader(content, s.cfg.ProcessMaxBytes))
	if readErr != nil {
		return res, nil, fmt.Errorf("read artifact content: %w", readErr)
	}
	res.BytesRead = int64(len(data))
	res.Bounded = a.SizeBytes > int64(len(data)) || a.Truncated
	switch format {
	case "json":
		return parseJSON(res, data)
	case "jsonl":
		return parseJSONL(res, data)
	case "csv", "tsv":
		return parseCSV(res, data, format == "tsv")
	case "sql":
		return parseSQL(res, data)
	case "xml", "html":
		return parseXML(res, data)
	default:
		return parseText(res, data)
	}
}

var secretColumnRe = regexp.MustCompile(`(?i)(password|passwd|pwd|hash|secret|token|api_?key|private_?key|salt|credential)`)

// columnCandidate turns one named field into structural and, when it looks
// credential-bearing, security observations. Values are never copied.
func columnCandidate(field, table string) []database.NewEnvironmentObservation {
	field = strings.TrimSpace(field)
	if field == "" || len(field) > 128 {
		return nil
	}
	subject := "tabular"
	loc := map[string]string{"column": field}
	if table != "" {
		subject = "table." + table
		loc["table"] = table
	}
	locJSON, _ := json.Marshal(loc)
	obs := []database.NewEnvironmentObservation{{
		Type: database.ObservationStructure, Subject: subject, Predicate: "contains_column", Object: field,
		Confidence: 0.98, EpistemicState: database.EpistemicObserved,
		SourceLocation: string(locJSON), SourceRecord: "column:" + field,
	}}
	if secretColumnRe.MatchString(field) {
		obs = append(obs, database.NewEnvironmentObservation{
			Type: database.ObservationSecurity, Subject: subject, Predicate: "contains_credential_column", Object: field,
			Confidence: 0.95, EpistemicState: database.EpistemicObserved,
			SourceLocation: string(locJSON), SourceRecord: "column:" + field,
		})
	}
	if strings.HasSuffix(strings.ToLower(field), "_id") && len(field) > 3 && table != "" {
		obs = append(obs, database.NewEnvironmentObservation{
			Type: database.ObservationRelationship, Subject: subject + "." + field, Predicate: "named_like_reference", Object: strings.TrimSuffix(field, "_id"),
			Confidence: 0.6, EpistemicState: database.EpistemicInferred,
			SourceLocation: string(locJSON), SourceRecord: "column:" + field,
		})
	}
	return obs
}

func parseJSON(res ProcessingResult, data []byte) (ProcessingResult, []database.NewEnvironmentObservation, error) {
	var v any
	dec := json.NewDecoder(strings.NewReader(string(data)))
	if err := dec.Decode(&v); err != nil {
		res.Summary = "JSON document (bounded preview; the document did not parse completely)"
		res.Note = err.Error()
		res.Facts = []ProcessingFact{{Type: "json_parse", Name: "incomplete", Detail: "bounded or malformed"}}
		return res, nil, nil
	}
	var obs []database.NewEnvironmentObservation
	keyObs := func(prefix string, keys []string) {
		for _, k := range keys {
			if len(obs) >= maxObservationsPerRun {
				return
			}
			locJSON, _ := json.Marshal(map[string]string{"path": prefix + k})
			obs = append(obs, database.NewEnvironmentObservation{
				Type: database.ObservationStructure, Subject: "document", Predicate: "has_field", Object: k,
				Confidence: 0.95, EpistemicState: database.EpistemicObserved, SourceLocation: string(locJSON),
				SourceRecord: prefix + k,
			})
			if secretColumnRe.MatchString(k) {
				obs = append(obs, database.NewEnvironmentObservation{
					Type: database.ObservationSecurity, Subject: "document", Predicate: "contains_credential_field", Object: k,
					Confidence: 0.9, EpistemicState: database.EpistemicObserved, SourceLocation: string(locJSON),
					SourceRecord: prefix + k,
				})
			}
		}
	}
	switch t := v.(type) {
	case map[string]any:
		res.Summary = fmt.Sprintf("JSON object with %d top-level keys", len(t))
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		keyObs("", keys)
		for _, k := range keys {
			if len(res.Facts) >= 128 {
				break
			}
			res.Facts = append(res.Facts, ProcessingFact{Type: "json_key", Name: k})
		}
	case []any:
		res.Summary = fmt.Sprintf("JSON array with %d elements", len(t))
		if len(t) > 0 {
			if obj, ok := t[0].(map[string]any); ok {
				res.Note = "elements are objects; keys describe the first element"
				keys := make([]string, 0, len(obj))
				for k := range obj {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				keyObs("[]", keys)
				for _, k := range keys {
					if len(res.Facts) >= 128 {
						break
					}
					res.Facts = append(res.Facts, ProcessingFact{Type: "json_element_key", Name: k})
				}
			}
		}
	default:
		res.Summary = "JSON scalar document"
	}
	return res, obs, nil
}

func parseJSONL(res ProcessingResult, data []byte) (ProcessingResult, []database.NewEnvironmentObservation, error) {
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
	var obs []database.NewEnvironmentObservation
	for k := range keys {
		locJSON, _ := json.Marshal(map[string]string{"field": k})
		obs = append(obs, database.NewEnvironmentObservation{
			Type: database.ObservationStructure, Subject: "records", Predicate: "has_field", Object: k,
			Confidence: 0.95, EpistemicState: database.EpistemicObserved, SourceLocation: string(locJSON),
		})
		if secretColumnRe.MatchString(k) {
			obs = append(obs, database.NewEnvironmentObservation{
				Type: database.ObservationSecurity, Subject: "records", Predicate: "contains_credential_field", Object: k,
				Confidence: 0.9, EpistemicState: database.EpistemicObserved, SourceLocation: string(locJSON),
			})
		}
		res.Facts = append(res.Facts, ProcessingFact{Type: "jsonl_key", Name: k})
	}
	return res, obs, nil
}

func parseCSV(res ProcessingResult, data []byte, tsv bool) (ProcessingResult, []database.NewEnvironmentObservation, error) {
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
		return res, nil, nil
	}
	res.Summary = fmt.Sprintf("Tabular data with %d columns", len(header))
	var obs []database.NewEnvironmentObservation
	for _, h := range header {
		if len(res.Facts) < 128 {
			res.Facts = append(res.Facts, ProcessingFact{Type: "column", Name: strings.TrimSpace(h)})
		}
		obs = append(obs, columnCandidate(h, "")...)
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
	return res, obs, nil
}

var sqlTableRe = regexp.MustCompile(`(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?[` + "`" + `"\[]?([\w$.]+)`)
var sqlInsertRe = regexp.MustCompile(`(?i)insert\s+into\s+[` + "`" + `"\[]?([\w$.]+)`)
var sqlCreateParenRe = regexp.MustCompile(`(?is)create\s+table\s+(?:if\s+not\s+exists\s+)?[` + "`" + `"\[]?([\w$.]+)[` + "`" + `"\]]?\s*\(`)

// sqlTableColumns returns the top-level column definitions of each CREATE TABLE
// body. Constraint clauses are skipped; nested parentheses are respected.
func sqlTableColumns(text string) map[string][]string {
	out := map[string][]string{}
	for _, m := range sqlCreateParenRe.FindAllStringSubmatchIndex(text, 200) {
		table := strings.Trim(text[m[2]:m[3]], "`\"[]")
		start := m[1]
		depth := 1
		end := -1
		inQuote := byte(0)
		for i := start; i < len(text); i++ {
			c := text[i]
			if inQuote != 0 {
				if c == inQuote {
					inQuote = 0
				}
				continue
			}
			switch c {
			case '\'', '"', '`':
				inQuote = c
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					end = i
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			continue
		}
		body := text[start:end]
		for _, def := range splitTopLevel(body) {
			def = strings.TrimSpace(def)
			if def == "" {
				continue
			}
			lower := strings.ToLower(def)
			if strings.HasPrefix(lower, "primary ") || strings.HasPrefix(lower, "foreign ") ||
				strings.HasPrefix(lower, "unique ") || strings.HasPrefix(lower, "key ") ||
				strings.HasPrefix(lower, "constraint ") || strings.HasPrefix(lower, "index ") ||
				strings.HasPrefix(lower, "check ") || strings.HasPrefix(lower, "fulltext ") {
				continue
			}
			fields := strings.Fields(def)
			if len(fields) == 0 {
				continue
			}
			col := strings.Trim(fields[0], "`\"[]")
			if col != "" && len(out[table]) < 256 {
				out[table] = append(out[table], col)
			}
		}
	}
	return out
}

func splitTopLevel(s string) []string {
	var parts []string
	depth := 0
	inQuote := byte(0)
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			inQuote = c
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func parseSQL(res ProcessingResult, data []byte) (ProcessingResult, []database.NewEnvironmentObservation, error) {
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
	var obs []database.NewEnvironmentObservation
	for t := range tables {
		locJSON, _ := json.Marshal(map[string]string{"table": t})
		obs = append(obs, database.NewEnvironmentObservation{
			Type: database.ObservationStructure, Subject: "database", Predicate: "contains_table", Object: t,
			Confidence: 0.99, EpistemicState: database.EpistemicObserved, SourceLocation: string(locJSON),
			SourceRecord: "table:" + t,
		})
		res.Facts = append(res.Facts, ProcessingFact{Type: "db_table", Name: t, Detail: "declared"})
	}
	for t := range insertTables {
		if _, ok := tables[t]; ok {
			continue
		}
		obs = append(obs, database.NewEnvironmentObservation{
			Type: database.ObservationStructure, Subject: "database", Predicate: "contains_table", Object: t,
			Confidence: 0.9, EpistemicState: database.EpistemicInferred, SourceRecord: "table:" + t,
		})
		res.Facts = append(res.Facts, ProcessingFact{Type: "db_table", Name: t, Detail: "referenced by insert"})
	}
	for table, columns := range sqlTableColumns(text) {
		for _, col := range columns {
			if len(res.Facts) < 512 {
				res.Facts = append(res.Facts, ProcessingFact{Type: "db_column", Name: col, Detail: table})
			}
			obs = append(obs, columnCandidate(col, table)...)
			if len(obs) >= maxObservationsPerRun {
				break
			}
		}
	}
	return res, obs, nil
}

func parseXML(res ProcessingResult, data []byte) (ProcessingResult, []database.NewEnvironmentObservation, error) {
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
	var obs []database.NewEnvironmentObservation
	if root != "" {
		locJSON, _ := json.Marshal(map[string]string{"element": root})
		obs = append(obs, database.NewEnvironmentObservation{
			Type: database.ObservationStructure, Subject: "markup", Predicate: "root_element", Object: root,
			Confidence: 0.98, EpistemicState: database.EpistemicObserved, SourceLocation: string(locJSON),
		})
	}
	for e := range elements {
		if e == root {
			continue
		}
		locJSON, _ := json.Marshal(map[string]string{"element": e})
		obs = append(obs, database.NewEnvironmentObservation{
			Type: database.ObservationStructure, Subject: "markup", Predicate: "contains_element", Object: e,
			Confidence: 0.9, EpistemicState: database.EpistemicObserved, SourceLocation: string(locJSON),
		})
		res.Facts = append(res.Facts, ProcessingFact{Type: "xml_element", Name: e})
	}
	return res, obs, nil
}

func parseText(res ProcessingResult, data []byte) (ProcessingResult, []database.NewEnvironmentObservation, error) {
	text := string(data)
	lines := strings.Count(text, "\n")
	if len(text) > 0 && !strings.HasSuffix(text, "\n") {
		lines++
	}
	res.Summary = fmt.Sprintf("Text output with %d lines (bounded to the processing budget)", lines)
	if res.Bounded {
		res.Note = "line count covers the processed prefix only"
	}
	return res, nil, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
