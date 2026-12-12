package modelready

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"

	"veritysec/internal/openai"
)

// Classification is the mapping of a provider error onto a status and reason.
type Classification struct {
	Status     Status
	Reason     Reason
	HTTPStatus int
	Detail     string
}

var statusRe = regexp.MustCompile(`(?:^|[^0-9A-Za-z])([45]\d\d)(?:[^0-9]|$)`)

var (
	billingWords = []string{"insufficient", "credit", "billing", "payment required", "quota", "balance", "exceeded your current"}
	policyWords  = []string{"content_policy", "content_filter", "content filter", "safety", "policy violation", "usage policy", "refus"}
)

// Classify maps a provider/transport error to a readiness classification. It never
// includes request headers or keys; the detail is a short, truncated error text.
func Classify(err error) Classification {
	if err == nil {
		return Classification{Status: StatusReady, Reason: ReasonOK}
	}
	code := 0
	var apiErr *openai.APIError
	if errors.As(err, &apiErr) {
		code = apiErr.StatusCode
	}
	msg := err.Error()
	if code == 0 {
		if m := statusRe.FindStringSubmatch(msg); m != nil {
			code, _ = strconv.Atoi(m[1])
		}
	}
	low := strings.ToLower(msg)
	detail := truncate(msg, 300)
	mk := func(s Status, r Reason) Classification {
		return Classification{Status: s, Reason: r, HTTPStatus: code, Detail: detail}
	}
	has := func(words []string) bool {
		for _, w := range words {
			if strings.Contains(low, w) {
				return true
			}
		}
		return false
	}
	switch {
	case code == 402 || (code >= 400 && code < 500 && code != 429 && code != 401 && has(billingWords) && !strings.Contains(low, "rate limit")):
		return mk(StatusUnavailable, ReasonQuotaBilling)
	case code == 429:
		if has([]string{"insufficient_quota", "credit", "billing", "exceeded your current quota"}) {
			return mk(StatusUnavailable, ReasonQuotaBilling)
		}
		return mk(StatusDegraded, ReasonRateLimited)
	case code == 401 || code == 403:
		return mk(StatusUnavailable, ReasonAuthFailed)
	case code == 400 && has(policyWords):
		return mk(StatusPolicyRestricted, ReasonPolicyRefusal)
	case code >= 500:
		return mk(StatusUnavailable, ReasonHTTPError)
	case code >= 400:
		return mk(StatusUnavailable, ReasonHTTPError)
	case strings.Contains(low, "x509") || strings.Contains(low, "tls:") || strings.Contains(low, "certificate"):
		return mk(StatusUnavailable, ReasonTLS)
	}
	var ne net.Error
	if errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		has([]string{"no such host", "connection refused", "timeout", "deadline exceeded", "eof", "connection reset"}) {
		return mk(StatusUnavailable, ReasonNetwork)
	}
	return mk(StatusUnavailable, ReasonHTTPError)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
