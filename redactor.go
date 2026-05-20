package piiscan

import (
	"regexp"

	"lazuli.dev/runtime/lazuli/observability"
)

func init() {
	observability.SetRedactor(&RichRedactor{})
}

// RichRedactor masks PII, identifiers, and common operational secrets before
// observability payloads leave the process.
type RichRedactor struct{}

var _ observability.Redactor = (*RichRedactor)(nil)

// Redact implements observability.Redactor.
func (r *RichRedactor) Redact(text string) string {
	out := text
	for _, p := range richPatterns {
		out = p.regex.ReplaceAllString(out, p.mask)
	}
	return out
}

var richPatterns = []richPattern{
	{regexp.MustCompile(`\d{3}\.\d{3}\.\d{3}-\d{2}`), "***.***.***-**"},
	{regexp.MustCompile(`\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}`), "**.***.***/****-**"},
	{regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`), "***@***.***"},
	{regexp.MustCompile(`\b(?:\d{4}[ -]?){3}\d{4}\b`), "**** **** **** ****"},
	{regexp.MustCompile(`(?:\+\d{1,3}[\s.-]?)?(?:\(\d{1,4}\)|\d{1,4})[\s.-]\d{3,5}[\s.-]\d{4}\b`), "+** *** *** ****"},
	{regexp.MustCompile(`\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b`), "**** **** **** **** ****"},
	{regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), "***-**-****"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`), "***.***.***"},
	{regexp.MustCompile(`(?i)\b(?:api[_-]?key|token|secret)\s*[:=]\s*['"]?[A-Za-z0-9_-]{16,}['"]?`), "api_key=***"},
	{regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`), "***.***.***.***"},
	{regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b`), "****:****:****"},
}

type richPattern struct {
	regex *regexp.Regexp
	mask  string
}
