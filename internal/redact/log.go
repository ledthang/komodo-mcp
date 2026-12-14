// Package redact sanitizes untrusted log tails without exposing raw credentials.
package redact

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	full     = "[REDACTED LINE]"
	mask     = "[REDACTED]"
	maxBytes = 4096
)

var (
	sgr        = regexp.MustCompile("\\x1b\\[[0-9;:]*m")
	sensitive  = regexp.MustCompile("(?i)authorization|password|passwd|token|secret|api[_-]?key|cookie|credential|private[ _-]?key|passphrase|access[_-]?key|session[_-]?id|signature|connection[_-]?string|bearer|basic[ ]+[a-z0-9+/=]+")
	assignment = regexp.MustCompile("(?i)\\b(?:x-api-key|x-api-secret|authorization|proxy-authorization|password|passwd|(?:access|refresh|auth)[_-]?token|token|(?:client[_-]?)?secret|api[_-]?key|(?:set-)?cookie|credential|private[ _-]?key|passphrase|access[_-]?key|session[_-]?id|signature|connection[_-]?string|auth|session)\\s*[:=]\\s*")
	urlPattern = regexp.MustCompile("[A-Za-z][A-Za-z0-9+.-]*://[^\\s<>\"']*")
	opaque     = regexp.MustCompile("[A-Za-z0-9_+/-]{32,}={0,2}")
	jwt        = regexp.MustCompile("[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}")
	jsonKey    = regexp.MustCompile("^[A-Za-z0-9_.-]{1,128}$")
	timestamp  = regexp.MustCompile("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:\\d{2})[ \\t]")
)

// Coverage counts the emitted lines, not application readiness.
type Coverage struct {
	InputLines             int  `json:"input_lines"`
	LinesReturned          int  `json:"lines_returned"`
	LinesOmitted           int  `json:"lines_omitted"`
	FullyRedactedLines     int  `json:"fully_redacted_lines"`
	PartiallyRedactedLines int  `json:"partially_redacted_lines"`
	ReadableLines          int  `json:"readable_lines"`
	Truncated              bool `json:"truncated"`
}

type line struct {
	text string
	kind int
}

func secretVariants(secrets []string) []string {
	seen := map[string]bool{}
	for _, s := range secrets {
		if s == "" {
			continue
		}
		seen[s] = true
		if len(s) >= 4 {
			b := []byte(s)
			for _, v := range []string{base64.StdEncoding.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b), base64.URLEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b), hex.EncodeToString(b), url.QueryEscape(s), url.PathEscape(s)} {
				seen[v] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

func replaceKnown(s string, secrets []string) string {
	for _, v := range secrets {
		s = strings.ReplaceAll(s, v, mask)
	}
	return s
}

func unsafeControl(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r != '\t' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf)) {
			return true
		}
	}
	return false
}

func maskValues(s string, secrets []string) string {
	s = replaceKnown(s, secrets)
	s = urlPattern.ReplaceAllString(s, "[REDACTED URL]")
	s = jwt.ReplaceAllString(s, mask)
	return opaque.ReplaceAllString(s, mask)
}

// Mask an assignment's entire suffix rather than guessing a value delimiter.
func sanitizeText(s string, secrets []string) (string, bool) {
	if unsafeControl(s) {
		return full, false
	}
	if loc := assignment.FindStringIndex(s); loc != nil {
		prefix := maskValues(s[:loc[0]], secrets)
		if sensitive.MatchString(prefix) || strings.Contains(prefix, "://") {
			return full, false
		}
		return prefix + replaceKnown(s[loc[0]:loc[1]], secrets) + mask, true
	}
	s = maskValues(s, secrets)
	if strings.Contains(s, "://") || sensitive.MatchString(s) {
		return full, false
	}
	return s, true
}

// Only complete JSON objects with ordinary field names are accepted.
func sanitizeJSON(v any, secrets []string, depth int) (any, bool) {
	if depth > 16 {
		return nil, false
	}
	switch x := v.(type) {
	case map[string]any:
		for k, value := range x {
			if !jsonKey.MatchString(k) || replaceKnown(k, secrets) != k || opaque.MatchString(k) {
				return nil, false
			}
			if sensitive.MatchString(k) || strings.EqualFold(k, "auth") || strings.EqualFold(k, "session") || strings.EqualFold(k, "key") {
				x[k] = mask
				continue
			}
			safe, ok := sanitizeJSON(value, secrets, depth+1)
			if !ok {
				return nil, false
			}
			x[k] = safe
		}
		return x, true
	case []any:
		for i, value := range x {
			safe, ok := sanitizeJSON(value, secrets, depth+1)
			if !ok {
				return nil, false
			}
			x[i] = safe
		}
		return x, true
	case string:
		s, _ := sanitizeText(x, secrets)
		return s, true
	default:
		return v, true
	}
}

// Log sanitizes the stream before applying the tail and byte limits.
// Ambiguous multiline credentials suppress the rest of the stream.
func Log(raw string, tail int, credentials ...string) (string, Coverage) {
	var coverage Coverage
	if raw == "" {
		return "", coverage
	}
	secrets := secretVariants(credentials)
	parts := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	coverage.InputLines = len(parts)
	out := make([]line, 0, min(len(parts), max(tail, 0)))
	blocked := false
	continuation := false
	for i, original := range parts {
		s := sgr.ReplaceAllString(original, "")
		prefix := timestamp.FindString(s)
		body := strings.TrimPrefix(s, prefix)
		trim := strings.TrimSpace(body)
		upper := strings.ToUpper(s)
		safe := line{text: full, kind: 2}
		switch {
		case blocked:
		case strings.Contains(upper, "-----BEGIN") || strings.Contains(upper, "-----END"):
			blocked = true
		case continuation && (trim == "" || strings.HasPrefix(body, " ") || strings.HasPrefix(body, "\t")):
		case unsafeControl(s):
			continuation = false
		default:
			continuation = false
			if strings.HasPrefix(trim, "{") || strings.HasPrefix(trim, "[{") || strings.HasPrefix(trim, "[\"") {
				var obj map[string]any
				if json.Unmarshal([]byte(trim), &obj) != nil || obj == nil {
					blocked = true
				} else if v, ok := sanitizeJSON(obj, secrets, 0); ok {
					b, err := json.Marshal(v)
					if err == nil {
						safe = line{text: replaceKnown(prefix+string(b), secrets)}
					}
				}
			} else if loc := assignment.FindStringIndex(s); loc != nil {
				value := strings.TrimSpace(s[loc[1]:])
				if value == "" || value == "|" || value == ">" || strings.HasSuffix(value, "\\") || strings.HasPrefix(value, "\"") && !strings.HasSuffix(value, "\"") || strings.HasPrefix(value, "'") && !strings.HasSuffix(value, "'") {
					blocked = true
				}
				continuation = true
				if v, ok := sanitizeText(s, secrets); ok {
					safe = line{text: v}
				}
			} else if v, ok := sanitizeText(s, secrets); ok {
				safe = line{text: v}
			} else if sensitive.MatchString(trim) && (strings.HasSuffix(trim, ":") || strings.HasSuffix(trim, "=") || len(strings.Fields(trim)) == 1) {
				blocked = true
			}
		}
		if safe.text == full {
			safe.kind = 2
		} else if safe.text != original || strings.Contains(safe.text, mask) || strings.Contains(safe.text, "[REDACTED URL]") {
			safe.kind = 1
		}
		if len(safe.text) > maxBytes {
			safe = line{text: full, kind: 2}
			coverage.Truncated = true
		}
		if i >= len(parts)-max(tail, 0) {
			out = append(out, safe)
		}
	}
	size := 0
	start := len(out)
	for start > 0 {
		n := len(out[start-1].text)
		if start < len(out) {
			n++
		}
		if size+n > maxBytes {
			break
		}
		size += n
		start--
	}
	out = out[start:]
	emitted := make([]string, 0, len(out))
	for _, l := range out {
		emitted = append(emitted, l.text)
		switch l.kind {
		case 2:
			coverage.FullyRedactedLines++
		case 1:
			coverage.PartiallyRedactedLines++
		}
	}
	coverage.LinesReturned = len(out)
	coverage.LinesOmitted = coverage.InputLines - coverage.LinesReturned
	coverage.ReadableLines = coverage.LinesReturned - coverage.FullyRedactedLines
	coverage.Truncated = coverage.Truncated || coverage.LinesOmitted > 0
	return strings.Join(emitted, "\n"), coverage
}
