package assessment

import (
	"path/filepath"
	"regexp"
	"strings"
)

type TargetClassification struct {
	DomainID   string  `json:"domain_id"`
	Platform   string  `json:"platform,omitempty"`
	Confidence float64 `json:"confidence"`
	Reason     string  `json:"reason"`
}

type Classifier struct {
	registry *Registry
}

func NewClassifier(reg *Registry) *Classifier {
	return &Classifier{registry: reg}
}

func (c *Classifier) ClassifyFile(filename, mime string) []TargetClassification {
	return c.ClassifyInput(filename, mime, "", "")
}

func (c *Classifier) ClassifyInput(filename, mime, detectedKind, ocrText string) []TargetClassification {
	ext := strings.ToLower(filepath.Ext(filename))
	base := strings.ToLower(filepath.Base(filename))
	var results []TargetClassification

	switch ext {
	case ".apk", ".aab", ".xapk":
		results = append(results, TargetClassification{
			DomainID: "mobile_application", Platform: "android",
			Confidence: 0.95, Reason: "Android application package",
		})
	case ".ipa":
		results = append(results, TargetClassification{
			DomainID: "mobile_application", Platform: "ios",
			Confidence: 0.95, Reason: "iOS application archive",
		})
	case ".bin", ".img", ".hex", ".elf", ".uf2", ".s19", ".srec":
		results = append(results, TargetClassification{
			DomainID: "iot_device", Confidence: 0.7, Reason: "firmware/binary image",
		})
	case ".tf", ".tfvars", ".hcl":
		results = append(results, TargetClassification{
			DomainID: "cloud_infrastructure", Confidence: 0.9, Reason: "Terraform/HCL configuration",
		})
	case ".proto":
		results = append(results, TargetClassification{
			DomainID: "api_security", Confidence: 0.85, Reason: "gRPC protobuf definition",
		})
	case ".graphql", ".gql":
		results = append(results, TargetClassification{
			DomainID: "api_security", Confidence: 0.85, Reason: "GraphQL schema",
		})
	case ".wsdl":
		results = append(results, TargetClassification{
			DomainID: "api_security", Confidence: 0.85, Reason: "SOAP/WSDL service definition",
		})
	case ".har":
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.8, Reason: "HTTP archive (browser traffic capture)",
		})
		results = append(results, TargetClassification{
			DomainID: "api_security", Confidence: 0.7, Reason: "HTTP archive may contain API calls",
		})
	case ".pcap", ".pcapng", ".cap":
		results = append(results, TargetClassification{
			DomainID: "iot_device", Confidence: 0.6, Reason: "network capture (common in IoT/network assessment)",
		})
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.4, Reason: "network capture may contain HTTP traffic",
		})
	case ".pem", ".crt", ".cer", ".key", ".p12", ".pfx", ".jks":
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.6, Reason: "TLS certificate/key (transport security assessment)",
		})
	case ".ovpn", ".conf":
		if strings.Contains(base, "openvpn") || ext == ".ovpn" {
			results = append(results, TargetClassification{
				DomainID: "cloud_infrastructure", Confidence: 0.5, Reason: "VPN configuration",
			})
		}
	case ".sql", ".db", ".sqlite", ".sqlite3":
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.5, Reason: "database file (data exposure assessment)",
		})
	case ".env":
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.7, Reason: "environment file (secrets/config exposure)",
		})
		results = append(results, TargetClassification{
			DomainID: "cloud_infrastructure", Confidence: 0.6, Reason: "environment file may contain cloud credentials",
		})

	case ".json", ".yaml", ".yml":
		results = append(results, c.classifyStructuredFile(base)...)

	case ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar":
		results = append(results, c.classifyArchive(base)...)

	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg":
		results = append(results, c.classifyImage(base, ocrText)...)

	case ".pdf":
		results = append(results, c.classifyPDF(base, ocrText)...)

	case ".docx", ".doc", ".xlsx", ".xls", ".csv", ".pptx":
		results = append(results, c.classifyDocument(base, ocrText)...)

	case ".py", ".js", ".ts", ".go", ".java", ".rb", ".php", ".cs", ".cpp", ".c", ".rs", ".swift", ".kt":
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.4, Reason: "source code (may require code review)",
		})

	case ".xml":
		results = append(results, c.classifyXML(base)...)
	}

	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") {
		results = append(results, TargetClassification{
			DomainID: "cloud_infrastructure", Confidence: 0.75, Reason: "Dockerfile",
		})
	}
	if base == "docker-compose.yml" || base == "docker-compose.yaml" || base == "compose.yml" || base == "compose.yaml" {
		results = append(results, TargetClassification{
			DomainID: "cloud_infrastructure", Confidence: 0.8, Reason: "Docker Compose configuration",
		})
	}
	if base == ".env" || base == ".env.production" || base == ".env.local" {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.7, Reason: "environment secrets file",
		})
	}

	if detectedKind != "" {
		results = append(results, c.classifyByDetectedKind(detectedKind)...)
	}
	if mime != "" {
		results = append(results, c.classifyByMIME(mime)...)
	}
	if ocrText != "" && len(results) == 0 {
		results = append(results, c.classifyByOCRContent(ocrText)...)
	}

	if len(results) == 0 {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.2,
			Reason: "unknown file type — will attempt content analysis during assessment",
		})
	}

	return deduplicateClassifications(results)
}

func (c *Classifier) classifyStructuredFile(base string) []TargetClassification {
	var results []TargetClassification
	if isAPISpec(base) {
		results = append(results, TargetClassification{
			DomainID: "api_security", Confidence: 0.85, Reason: "API specification file",
		})
	}
	if isIaCFile(base) {
		results = append(results, TargetClassification{
			DomainID: "cloud_infrastructure", Confidence: 0.8, Reason: "Infrastructure-as-code file",
		})
	}
	if isK8sFile(base) {
		results = append(results, TargetClassification{
			DomainID: "cloud_infrastructure", Confidence: 0.85, Reason: "Kubernetes manifest",
		})
	}
	if strings.Contains(base, "package") || strings.Contains(base, "composer") || strings.Contains(base, "gemfile") || strings.Contains(base, "pipfile") {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.5, Reason: "dependency manifest (supply chain assessment)",
		})
	}
	return results
}

func (c *Classifier) classifyArchive(base string) []TargetClassification {
	var results []TargetClassification
	if strings.Contains(base, "firmware") || strings.Contains(base, "flash") || strings.Contains(base, "update") {
		results = append(results, TargetClassification{
			DomainID: "iot_device", Confidence: 0.75, Reason: "archive with firmware-related name",
		})
	}
	if strings.HasSuffix(base, ".apk.zip") || strings.Contains(base, "android") {
		results = append(results, TargetClassification{
			DomainID: "mobile_application", Platform: "android", Confidence: 0.7, Reason: "archive with Android-related name",
		})
	}
	if strings.Contains(base, "source") || strings.Contains(base, "src") || strings.Contains(base, "code") {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.5, Reason: "source code archive",
		})
	}
	if len(results) == 0 {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.3,
			Reason: "archive file — contents will be analyzed during assessment",
		})
	}
	return results
}

func (c *Classifier) classifyImage(base, ocrText string) []TargetClassification {
	var results []TargetClassification

	if strings.Contains(base, "screenshot") || strings.Contains(base, "screen") {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.5, Reason: "screenshot (likely application UI)",
		})
	}
	if strings.Contains(base, "mobile") || strings.Contains(base, "android") || strings.Contains(base, "phone") {
		results = append(results, TargetClassification{
			DomainID: "mobile_application", Confidence: 0.5, Reason: "image with mobile-related name",
		})
	}
	if strings.Contains(base, "network") || strings.Contains(base, "topology") || strings.Contains(base, "architecture") || strings.Contains(base, "diagram") {
		results = append(results, TargetClassification{
			DomainID: "cloud_infrastructure", Confidence: 0.5, Reason: "network/architecture diagram",
		})
	}

	if ocrText != "" {
		results = append(results, c.classifyByOCRContent(ocrText)...)
	}

	if len(results) == 0 {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.2,
			Reason: "image file — will be analyzed with OCR/vision during assessment",
		})
	}
	return results
}

func (c *Classifier) classifyPDF(base, ocrText string) []TargetClassification {
	var results []TargetClassification

	if strings.Contains(base, "scope") || strings.Contains(base, "authorization") || strings.Contains(base, "rules-of-engagement") || strings.Contains(base, "roe") {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.6,
			Reason: "scope/authorization document — defines assessment boundaries",
		})
	}
	if strings.Contains(base, "pentest") || strings.Contains(base, "assessment") || strings.Contains(base, "audit") || strings.Contains(base, "report") {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.5,
			Reason: "previous assessment/audit report — reference material",
		})
	}
	if strings.Contains(base, "architecture") || strings.Contains(base, "design") || strings.Contains(base, "diagram") {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.5,
			Reason: "architecture/design document",
		})
		results = append(results, TargetClassification{
			DomainID: "cloud_infrastructure", Confidence: 0.4,
			Reason: "architecture document may describe infrastructure",
		})
	}
	if strings.Contains(base, "api") || strings.Contains(base, "swagger") || strings.Contains(base, "openapi") {
		results = append(results, TargetClassification{
			DomainID: "api_security", Confidence: 0.7,
			Reason: "API documentation",
		})
	}
	if strings.Contains(base, "mobile") || strings.Contains(base, "android") || strings.Contains(base, "ios") {
		results = append(results, TargetClassification{
			DomainID: "mobile_application", Confidence: 0.6,
			Reason: "mobile-related documentation",
		})
	}

	if ocrText != "" {
		results = append(results, c.classifyByOCRContent(ocrText)...)
	}

	if len(results) == 0 {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.3,
			Reason: "PDF document — will be analyzed for scope, targets, and context during assessment",
		})
	}
	return results
}

func (c *Classifier) classifyDocument(base, ocrText string) []TargetClassification {
	var results []TargetClassification

	if strings.Contains(base, "scope") || strings.Contains(base, "asset") {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.6,
			Reason: "scope/asset document",
		})
	}
	if strings.Contains(base, "network") || strings.Contains(base, "infra") || strings.Contains(base, "cloud") {
		results = append(results, TargetClassification{
			DomainID: "cloud_infrastructure", Confidence: 0.6,
			Reason: "infrastructure documentation",
		})
	}

	if ocrText != "" {
		results = append(results, c.classifyByOCRContent(ocrText)...)
	}

	if len(results) == 0 {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.3,
			Reason: "document file — will be analyzed for scope and targets during assessment",
		})
	}
	return results
}

func (c *Classifier) classifyXML(base string) []TargetClassification {
	var results []TargetClassification
	if strings.Contains(base, "androidmanifest") || strings.Contains(base, "manifest") {
		results = append(results, TargetClassification{
			DomainID: "mobile_application", Platform: "android", Confidence: 0.9,
			Reason: "Android manifest file",
		})
	}
	if strings.Contains(base, "pom") || strings.Contains(base, "web.xml") || strings.Contains(base, "beans") {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.6,
			Reason: "Java web application configuration",
		})
	}
	if strings.Contains(base, "wsdl") || strings.Contains(base, "soap") {
		results = append(results, TargetClassification{
			DomainID: "api_security", Confidence: 0.8,
			Reason: "SOAP/WSDL service definition",
		})
	}
	if strings.Contains(base, "nmap") || strings.Contains(base, "scan") {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.6,
			Reason: "scan results XML",
		})
	}
	return results
}

var (
	ocrURLRe    = regexp.MustCompile(`https?://[^\s]+`)
	ocrIPRe     = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	ocrAPKRe    = regexp.MustCompile(`(?i)\b(android|apk|google\s*play|mobile\s*app|activity|intent|manifest)\b`)
	ocrIOSRe    = regexp.MustCompile(`(?i)\b(ios|iphone|ipad|swift|xcode|app\s*store|entitlement|plist)\b`)
	ocrCloudRe  = regexp.MustCompile(`(?i)\b(aws|s3|ec2|lambda|azure|gcp|kubernetes|kubectl|kube-system|docker|terraform|iam|vpc|security\s*group|pod|namespace)\b`)
	ocrAPIRe    = regexp.MustCompile(`(?i)\b(api|endpoint|rest|graphql|grpc|swagger|openapi|bearer|oauth|jwt)\b`)
	ocrIoTRe    = regexp.MustCompile(`(?i)\b(firmware|uart|jtag|mqtt|coap|zigbee|ble|bluetooth|embedded|gpio)\b`)
	ocrWebRe    = regexp.MustCompile(`(?i)\b(login|password|session|cookie|csrf|xss|injection|sql|admin\s*panel|dashboard)\b`)
)

func (c *Classifier) classifyByOCRContent(text string) []TargetClassification {
	var results []TargetClassification

	if ocrAPKRe.MatchString(text) {
		results = append(results, TargetClassification{
			DomainID: "mobile_application", Platform: "android", Confidence: 0.6,
			Reason: "OCR detected Android-related content",
		})
	}
	if ocrIOSRe.MatchString(text) {
		results = append(results, TargetClassification{
			DomainID: "mobile_application", Platform: "ios", Confidence: 0.6,
			Reason: "OCR detected iOS-related content",
		})
	}
	if ocrCloudRe.MatchString(text) {
		results = append(results, TargetClassification{
			DomainID: "cloud_infrastructure", Confidence: 0.6,
			Reason: "OCR detected cloud/infrastructure content",
		})
	}
	if ocrAPIRe.MatchString(text) {
		results = append(results, TargetClassification{
			DomainID: "api_security", Confidence: 0.6,
			Reason: "OCR detected API-related content",
		})
	}
	if ocrIoTRe.MatchString(text) {
		results = append(results, TargetClassification{
			DomainID: "iot_device", Confidence: 0.6,
			Reason: "OCR detected IoT/embedded content",
		})
	}
	if ocrWebRe.MatchString(text) {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.5,
			Reason: "OCR detected web security content",
		})
	}
	if ocrURLRe.MatchString(text) {
		urls := ocrURLRe.FindAllString(text, 5)
		for _, u := range urls {
			results = append(results, c.ClassifyTarget(u)...)
		}
	}

	return results
}

func (c *Classifier) classifyByDetectedKind(kind string) []TargetClassification {
	switch kind {
	case "image_png", "image_jpeg", "image_gif", "image_webp":
		return []TargetClassification{{
			DomainID: "web_application", Confidence: 0.2,
			Reason: "image — will be analyzed with OCR/vision during assessment",
		}}
	case "pdf":
		return []TargetClassification{{
			DomainID: "web_application", Confidence: 0.3,
			Reason: "PDF document",
		}}
	case "pcap", "pcapng":
		return []TargetClassification{
			{DomainID: "iot_device", Confidence: 0.6, Reason: "network capture"},
			{DomainID: "web_application", Confidence: 0.4, Reason: "network capture may contain HTTP traffic"},
		}
	case "source_code":
		return []TargetClassification{{
			DomainID: "web_application", Confidence: 0.5,
			Reason: "source code for review",
		}}
	case "binary_unknown":
		return []TargetClassification{{
			DomainID: "iot_device", Confidence: 0.5,
			Reason: "unknown binary (possible firmware)",
		}}
	}
	return nil
}

func (c *Classifier) classifyByMIME(mime string) []TargetClassification {
	switch {
	case strings.Contains(mime, "android"), strings.Contains(mime, "java-archive"):
		return []TargetClassification{{DomainID: "mobile_application", Platform: "android", Confidence: 0.9, Reason: "Android MIME type"}}
	case strings.Contains(mime, "pdf"):
		return []TargetClassification{{DomainID: "web_application", Confidence: 0.3, Reason: "PDF document"}}
	case strings.Contains(mime, "image/"):
		return []TargetClassification{{DomainID: "web_application", Confidence: 0.2, Reason: "image file"}}
	case strings.Contains(mime, "pcap"), strings.Contains(mime, "vnd.tcpdump"):
		return []TargetClassification{
			{DomainID: "iot_device", Confidence: 0.6, Reason: "network capture MIME"},
		}
	case strings.Contains(mime, "octet-stream"):
		return []TargetClassification{{DomainID: "iot_device", Confidence: 0.3, Reason: "binary data (possible firmware)"}}
	}
	return nil
}

func (c *Classifier) ClassifyTarget(target string) []TargetClassification {
	lower := strings.ToLower(target)
	var results []TargetClassification

	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.7, Reason: "HTTP(S) URL target",
		})
		if strings.Contains(lower, "/api/") || strings.Contains(lower, "/v1/") ||
			strings.Contains(lower, "/v2/") || strings.Contains(lower, "/v3/") ||
			strings.Contains(lower, "/graphql") || strings.Contains(lower, "/rest/") ||
			strings.Contains(lower, "swagger") || strings.Contains(lower, "openapi") {
			results = append(results, TargetClassification{
				DomainID: "api_security", Confidence: 0.85, Reason: "API path pattern in URL",
			})
		}
	}

	if isIPAddress(target) || isDomain(target) {
		results = append(results, TargetClassification{
			DomainID: "web_application", Confidence: 0.5, Reason: "network target (may host web services)",
		})
	}

	if strings.Contains(lower, "play.google.com") || strings.Contains(lower, "apps.apple.com") || strings.Contains(lower, "itunes.apple.com") {
		results = append(results, TargetClassification{
			DomainID: "mobile_application", Confidence: 0.9, Reason: "app store URL",
		})
		if strings.Contains(lower, "play.google.com") {
			results[len(results)-1].Platform = "android"
		} else {
			results[len(results)-1].Platform = "ios"
		}
	}

	return results
}

func isAPISpec(base string) bool {
	return strings.Contains(base, "swagger") || strings.Contains(base, "openapi") ||
		strings.Contains(base, "api-spec") || strings.Contains(base, "apispec") ||
		strings.Contains(base, "api-doc") || strings.Contains(base, "postman")
}

func isIaCFile(base string) bool {
	return strings.Contains(base, "cloudformation") || strings.Contains(base, "ansible") ||
		strings.Contains(base, "pulumi") || strings.Contains(base, "bicep")
}

func isK8sFile(base string) bool {
	return strings.Contains(base, "kubernetes") || strings.Contains(base, "k8s") ||
		strings.Contains(base, "helm") || strings.Contains(base, "deployment") ||
		strings.Contains(base, "service.yaml") || strings.Contains(base, "ingress")
}

func isIPAddress(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

func isDomain(s string) bool {
	if strings.Contains(s, "/") || strings.Contains(s, " ") {
		return false
	}
	return strings.Contains(s, ".")
}

func deduplicateClassifications(in []TargetClassification) []TargetClassification {
	best := make(map[string]TargetClassification)
	for _, c := range in {
		key := c.DomainID
		if c.Platform != "" {
			key += ":" + c.Platform
		}
		if existing, ok := best[key]; !ok || c.Confidence > existing.Confidence {
			best[key] = c
		}
	}
	out := make([]TargetClassification, 0, len(best))
	for _, c := range best {
		out = append(out, c)
	}
	return out
}
