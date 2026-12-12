package registry

import "testing"

func TestRateLimitError(t *testing.T) {
	if got := rateLimitError("120").Error(); got != "registry rate limited; retry after 120 seconds" {
		t.Fatal(got)
	}
	if got := rateLimitError("private arbitrary text").Error(); got != "registry rate limited" {
		t.Fatal(got)
	}
}

func TestRedirectPolicyDiagnostic(t *testing.T) {
	if got := redirectDiagnostic(errRegistryPrivate).Error(); got != "blob redirect blocked: non-public DNS answer" {
		t.Fatal(got)
	}
	if got := redirectDiagnostic(errRegistryConnect).Error(); got != "blob redirect connection failed" {
		t.Fatal(got)
	}
}
