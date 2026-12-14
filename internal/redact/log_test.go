package redact

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestDiagnosticContext(t *testing.T) {
	raw := strings.Join([]string{
		"\x1b[31m2026-01-01 10:00:00 ERROR [example.integration] TimeoutError\x1b[0m",
		"\x1b[32m[2026-01-01 10:00:01] info: mqtt: connected\x1b[0m",
		"2026-01-01T10:00:02Z {\"level\":\"error\",\"logger\":\"example\",\"message\":\"database unavailable\",\"password\":\"fixture-password-value\",\"nested\":{\"token\":\"fixture-token-value\"}}",
		"2026-01-01 10:00:03 WARN request https://user:fixture-url-value@example.invalid/path?key=fixture-query-value",
		"2026-01-01 10:00:04 ERROR Authorization: Bearer fixture-auth-value",
		"Traceback (most recent call last):",
		"  File \"/app/worker.py\", line 10, in start",
		"TimeoutError: database unavailable",
	}, "\n")
	got, c := Log(raw, 100)
	for _, want := range []string{"ERROR [example.integration] TimeoutError", "mqtt: connected", "database unavailable", "WARN request", "ERROR Authorization:", "Traceback", "TimeoutError:"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing diagnostic context %q", want)
		}
	}
	for _, secret := range []string{"fixture-password-value", "fixture-token-value", "fixture-url-value", "fixture-query-value", "fixture-auth-value", "\x1b"} {
		if strings.Contains(got, secret) {
			t.Fatal("unsafe output")
		}
	}
	if c.LinesReturned != 8 || c.FullyRedactedLines+c.ReadableLines != 8 || c.PartiallyRedactedLines == 0 {
		t.Fatalf("invalid coverage: %+v", c)
	}
}

func TestKnownCredentialEncodings(t *testing.T) {
	secret := "fixture+credential/123"
	variants := []string{secret, base64.StdEncoding.EncodeToString([]byte(secret)), base64.RawURLEncoding.EncodeToString([]byte(secret)), hex.EncodeToString([]byte(secret)), url.QueryEscape(secret)}
	got, c := Log(strings.Join(variants, "\n"), 100, secret)
	for _, v := range variants {
		if strings.Contains(got, v) {
			t.Fatal("known credential leaked")
		}
	}
	if c.PartiallyRedactedLines != len(variants) {
		t.Fatalf("invalid coverage: %+v", c)
	}
}

func TestAmbiguousMultilineFailsClosed(t *testing.T) {
	for _, raw := range []string{
		"password:\nfixture multiline value\nnormal",
		"password=\"unfinished\nfixture multiline value\nnormal",
		"-----BEGIN PRIVATE KEY-----\nfixture multiline value\n-----END PRIVATE KEY-----",
		"{\"password\":\n\"fixture multiline value\"\n}",
		"Authorization: Basic fixture\n  fixture multiline value",
	} {
		got, _ := Log(raw, 2)
		if strings.Contains(got, "fixture multiline value") {
			t.Fatal("multiline credential leaked")
		}
	}
}

func TestBoundsAndCoverage(t *testing.T) {
	got, c := Log("old\npassword:\nfixture multiline value\nnormal", 2)
	if got != full+"\n"+full || !c.Truncated || c.InputLines != 4 || c.LinesOmitted != 2 || c.FullyRedactedLines != 2 || c.ReadableLines != 0 {
		t.Fatalf("invalid coverage: %+v", c)
	}
	got, c = Log(strings.Repeat("word ", 1000), 1)
	if len(got) > maxBytes || !c.Truncated || c.FullyRedactedLines != 1 {
		t.Fatalf("invalid size coverage: %+v", c)
	}
	got, c = Log("", 100)
	if got != "" || c.LinesReturned != 0 {
		t.Fatal("empty stream counted as log")
	}
	b, err := json.Marshal(c)
	if err != nil || !strings.Contains(string(b), "fully_redacted_lines") {
		t.Fatal("invalid wire metadata")
	}
}
