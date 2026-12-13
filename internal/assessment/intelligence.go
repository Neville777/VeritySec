package assessment

import (
	"regexp"
	"strings"
)

type IntentResult struct {
	Domains    []DomainMatch `json:"domains"`
	Objectives []string      `json:"objectives"`
	MissingInfo []string     `json:"missing_info,omitempty"`
}

type DomainMatch struct {
	DomainID   string  `json:"domain_id"`
	Title      string  `json:"title"`
	Confidence float64 `json:"confidence"`
	Reason     string  `json:"reason"`
}

type Intelligence struct {
	registry *Registry
}

func NewIntelligence(reg *Registry) *Intelligence {
	return &Intelligence{registry: reg}
}

func (ai *Intelligence) InterpretIntent(text string) *IntentResult {
	lower := strings.ToLower(text)
	result := &IntentResult{}
	seen := map[string]bool{}

	for _, d := range ai.registry.List() {
		conf, reason := ai.matchDomain(lower, d)
		if conf > 0 && !seen[d.ID] {
			seen[d.ID] = true
			result.Domains = append(result.Domains, DomainMatch{
				DomainID:   d.ID,
				Title:      d.Title,
				Confidence: conf,
				Reason:     reason,
			})
		}
	}

	sortDomainMatches(result.Domains)
	return result
}

func (ai *Intelligence) matchDomain(text string, d *Domain) (float64, string) {
	var best float64
	var reason string

	for _, alias := range d.Aliases {
		if strings.Contains(text, strings.ToLower(alias)) {
			score := 0.9
			if len(alias) > 3 {
				score = 0.95
			}
			if score > best {
				best = score
				reason = "explicit mention: " + alias
			}
		}
	}

	if strings.Contains(text, strings.ToLower(d.ID)) {
		if best < 0.95 {
			best = 0.95
			reason = "domain id match: " + d.ID
		}
	}

	for _, tt := range d.TargetTypes {
		if strings.Contains(text, strings.ToLower(tt)) {
			if best < 0.8 {
				best = 0.8
				reason = "target type match: " + tt
			}
		}
	}

	for _, tool := range d.Tools {
		if strings.Contains(text, strings.ToLower(tool)) {
			if best < 0.6 {
				best = 0.6
				reason = "tool mention: " + tool
			}
		}
	}

	if score, r := ai.matchHeuristics(text, d); score > best {
		best = score
		reason = r
	}

	return best, reason
}

var (
	apkRe       = regexp.MustCompile(`\.apk\b`)
	ipaRe       = regexp.MustCompile(`\.ipa\b`)
	firmwareRe  = regexp.MustCompile(`\b(firmware|\.bin\b|\.img\b|\.hex\b)`)
	k8sRe       = regexp.MustCompile(`\b(pod|deployment|kubectl|helm|container|docker)\b`)
	cloudAcctRe = regexp.MustCompile(`\b(s3|ec2|lambda|azure|gcloud|iam\s+polic)`)
	apiRe       = regexp.MustCompile(`\b(endpoint|api|/v[0-9]+/|swagger|openapi|graphql|grpc)\b`)
	webRe       = regexp.MustCompile(`\b(https?://|website|web\s*app|login\s*page|dashboard)\b`)
)

func (ai *Intelligence) matchHeuristics(text string, d *Domain) (float64, string) {
	switch d.ID {
	case "mobile_application":
		if apkRe.MatchString(text) {
			return 0.95, "APK file detected"
		}
		if ipaRe.MatchString(text) {
			return 0.95, "IPA file detected"
		}
	case "iot_device":
		if firmwareRe.MatchString(text) {
			return 0.85, "firmware/binary artifact detected"
		}
	case "cloud_infrastructure":
		if k8sRe.MatchString(text) {
			return 0.85, "container/orchestration keywords"
		}
		if cloudAcctRe.MatchString(text) {
			return 0.9, "cloud provider resource keywords"
		}
	case "api_security":
		if apiRe.MatchString(text) {
			return 0.85, "API keywords detected"
		}
	case "web_application":
		if webRe.MatchString(text) {
			return 0.75, "web application indicators"
		}
	}
	return 0, ""
}

func sortDomainMatches(matches []DomainMatch) {
	for i := 1; i < len(matches); i++ {
		key := matches[i]
		j := i - 1
		for j >= 0 && matches[j].Confidence < key.Confidence {
			matches[j+1] = matches[j]
			j--
		}
		matches[j+1] = key
	}
}
