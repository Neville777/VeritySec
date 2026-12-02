package artex

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"go.uber.org/zap"
)

// ArtifactType classifies an artifact for safe handling.
type ArtifactType string

const (
	ArtifactTypeText    ArtifactType = "text"
	ArtifactTypeJSON    ArtifactType = "json"
	ArtifactTypeXML     ArtifactType = "xml"
	ArtifactTypeBinary  ArtifactType = "binary"
	ArtifactTypeHTML    ArtifactType = "html"
	ArtifactTypeUnknown ArtifactType = "unknown"
)

const (
	DefaultMaxArtifactSize = 50 * 1024 * 1024 // 50 MiB
	DefaultTruncateAt      = 10 * 1024 * 1024  // 10 MiB
)

// IngestConfig controls what an ingestion allows.
type IngestConfig struct {
	MaxSize      int64
	AllowBinary  bool
	AllowHTML    bool
	StripScripts bool
	TruncateAt   int64
}

// DefaultIngestConfig returns conservative defaults.
func DefaultIngestConfig() IngestConfig {
	return IngestConfig{
		MaxSize:      DefaultMaxArtifactSize,
		AllowBinary:  false,
		AllowHTML:    true,
		StripScripts: true,
		TruncateAt:   DefaultTruncateAt,
	}
}

// ArtifactCheckResult is the result of checking an artifact.
type ArtifactCheckResult struct {
	Safe        bool         `json:"safe"`
	Type        ArtifactType `json:"type"`
	Size        int64        `json:"size"`
	Sanitized   bool         `json:"sanitized"`
	Warnings    []string     `json:"warnings,omitempty"`
	BlockReason string       `json:"block_reason,omitempty"`
	ContentHash string       `json:"content_hash"`
}

// ArtifactGuard validates and sanitizes artifacts before they enter the evidence pipeline.
type ArtifactGuard struct {
	logger *zap.Logger
}

// NewArtifactGuard creates an artifact guard.
func NewArtifactGuard(logger *zap.Logger) *ArtifactGuard {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &ArtifactGuard{logger: logger}
}

// Check inspects an artifact and reports whether it is safe to ingest.
func (g *ArtifactGuard) Check(content []byte, filename string, config IngestConfig) *ArtifactCheckResult {
	result := &ArtifactCheckResult{
		Size:        int64(len(content)),
		ContentHash: fmt.Sprintf("%x", sha256.Sum256(content)),
	}

	result.Type = classifyContent(content, filename)

	if config.MaxSize > 0 && result.Size > config.MaxSize {
		result.BlockReason = fmt.Sprintf("artifact size %d exceeds maximum %d bytes", result.Size, config.MaxSize)
		return result
	}

	if result.Type == ArtifactTypeBinary && !config.AllowBinary {
		result.BlockReason = "binary artifacts are not allowed by policy"
		return result
	}

	if result.Type == ArtifactTypeHTML && !config.AllowHTML {
		result.BlockReason = "HTML artifacts are not allowed by policy"
		return result
	}

	if result.Type == ArtifactTypeText || result.Type == ArtifactTypeJSON || result.Type == ArtifactTypeXML {
		if warnings := detectInjectionPatterns(content); len(warnings) > 0 {
			result.Warnings = append(result.Warnings, warnings...)
		}
	}

	if result.Type == ArtifactTypeHTML {
		if hasScriptContent(content) {
			result.Warnings = append(result.Warnings, "HTML contains <script> tags or event handlers")
			if config.StripScripts {
				result.Sanitized = true
			}
		}
	}

	if config.TruncateAt > 0 && result.Size > config.TruncateAt {
		result.Warnings = append(result.Warnings, fmt.Sprintf("artifact will be truncated from %d to %d bytes", result.Size, config.TruncateAt))
		result.Sanitized = true
	}

	result.Safe = true
	return result
}

// Sanitize cleans artifact content according to its type and config.
// Returns the sanitized content and any warnings generated during sanitization.
func (g *ArtifactGuard) Sanitize(content []byte, artifactType ArtifactType, config IngestConfig) ([]byte, []string) {
	var warnings []string
	out := content

	if config.TruncateAt > 0 && int64(len(out)) > config.TruncateAt {
		warnings = append(warnings, fmt.Sprintf("truncated from %d to %d bytes", len(out), config.TruncateAt))
		out = out[:config.TruncateAt]
	}

	if artifactType == ArtifactTypeHTML && config.StripScripts {
		cleaned, stripped := stripHTMLScripts(out)
		if stripped > 0 {
			warnings = append(warnings, fmt.Sprintf("removed %d script/event-handler regions", stripped))
			out = cleaned
		}
	}

	return out, warnings
}

// classifyContent determines the artifact type from content inspection and filename.
func classifyContent(content []byte, filename string) ArtifactType {
	if len(content) == 0 {
		return ArtifactTypeText
	}

	mime := http.DetectContentType(content)

	switch {
	case strings.HasPrefix(mime, "text/html"):
		return ArtifactTypeHTML
	case strings.HasPrefix(mime, "text/xml"), strings.HasPrefix(mime, "application/xml"):
		return ArtifactTypeXML
	case strings.HasPrefix(mime, "application/json"):
		return ArtifactTypeJSON
	case strings.HasPrefix(mime, "text/"):
		trimmed := bytes.TrimSpace(content)
		if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
			return ArtifactTypeJSON
		}
		if len(trimmed) > 0 && trimmed[0] == '<' {
			if bytes.Contains(trimmed[:min(len(trimmed), 500)], []byte("<?xml")) {
				return ArtifactTypeXML
			}
		}
		return ArtifactTypeText
	}

	ext := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(ext, ".json"):
		return ArtifactTypeJSON
	case strings.HasSuffix(ext, ".xml"), strings.HasSuffix(ext, ".nmap"):
		return ArtifactTypeXML
	case strings.HasSuffix(ext, ".html"), strings.HasSuffix(ext, ".htm"):
		return ArtifactTypeHTML
	case strings.HasSuffix(ext, ".txt"), strings.HasSuffix(ext, ".log"),
		strings.HasSuffix(ext, ".csv"), strings.HasSuffix(ext, ".md"):
		return ArtifactTypeText
	}

	if !isLikelyText(content) {
		return ArtifactTypeBinary
	}

	return ArtifactTypeText
}

var (
	scriptTagRe       = regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`)
	eventHandlerRe    = regexp.MustCompile(`(?i)\s+on\w+\s*=\s*["'][^"']*["']`)
	injectionPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\$\{.*?\}`),                                     // template injection
		regexp.MustCompile(`(?i)(?:;|\||&&)\s*(?:curl|wget|nc|bash|sh|python)`), // command chaining
		regexp.MustCompile(`(?i)<!--\s*#(?:exec|include)\b`),                    // SSI directives
		regexp.MustCompile(`(?i)<!\[CDATA\[.*?]]>`),                             // CDATA blocks
	}
)

func hasScriptContent(content []byte) bool {
	return scriptTagRe.Match(content) || eventHandlerRe.Match(content)
}

func stripHTMLScripts(content []byte) ([]byte, int) {
	count := 0
	out := scriptTagRe.ReplaceAllFunc(content, func(match []byte) []byte {
		count++
		return []byte("<!-- [script removed by artifact guard] -->")
	})
	out = eventHandlerRe.ReplaceAllFunc(out, func(match []byte) []byte {
		count++
		return nil
	})
	return out, count
}

func detectInjectionPatterns(content []byte) []string {
	var warnings []string
	for _, pat := range injectionPatterns {
		if loc := pat.FindIndex(content); loc != nil {
			start := loc[0]
			if start > 20 {
				start = loc[0] - 20
			}
			end := loc[1]
			if end+20 < len(content) {
				end = loc[1] + 20
			}
			context := string(content[start:end])
			if len(context) > 100 {
				context = context[:100]
			}
			warnings = append(warnings, fmt.Sprintf("potential injection pattern detected near: ...%s...", context))
		}
	}
	return warnings
}

func isLikelyText(content []byte) bool {
	check := content
	if len(check) > 8192 {
		check = check[:8192]
	}
	nonPrintable := 0
	for _, b := range check {
		if b == 0 {
			return false
		}
		if b < 0x20 && b != '\n' && b != '\r' && b != '\t' {
			nonPrintable++
		}
	}
	return float64(nonPrintable)/float64(len(check)) < 0.1
}

