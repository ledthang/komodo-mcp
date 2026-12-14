package registry

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestConfigRedirectURL(t *testing.T) {
	base, _ := url.Parse("https://ghcr.io/v2/example/blobs/sha256:abc")
	for _, loc := range []string{"https://cdn.example.com/blob?sig=abc", "/blob?sig=abc"} {
		if _, err := configRedirectURL(base, loc); err != nil {
			t.Fatal(err)
		}
	}
	for _, loc := range []string{"", "http://cdn.example.com/blob", "https://user:pass@cdn.example.com/blob", "https://cdn.example.com:8443/blob", "https://cdn.example.com/blob#fragment"} {
		if _, err := configRedirectURL(base, loc); err == nil {
			t.Errorf("accepted unsafe redirect %q", loc)
		}
	}
}

type redirectFixtureTransport func(*http.Request) (*http.Response, error)

func (f redirectFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestRedirectCDNCooldown(t *testing.T) {
	const host = "stress-cdn.example.invalid"
	var requests atomic.Int64
	t.Cleanup(func() {
		registryCooldowns.mu.Lock()
		delete(registryCooldowns.until, host)
		registryCooldowns.mu.Unlock()
	})
	c := &http.Client{Transport: redirectFixtureTransport(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" || r.Header.Get("X-Api-Key") != "" {
			t.Error("credentials forwarded to CDN")
		}
		code := http.StatusOK
		if strings.EqualFold(r.URL.Hostname(), host) {
			code = http.StatusTooManyRequests
		}
		return &http.Response{StatusCode: code, Header: http.Header{"Retry-After": []string{"120"}}, Body: io.NopCloser(strings.NewReader("fixture"))}, nil
	})}
	follow := func(location string) (*http.Response, error) {
		res := &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: http.Header{"Location": []string{location}}, Body: io.NopCloser(strings.NewReader(""))}
		return followConfigRedirectsWithClient(context.Background(), res, "https://registry.example.invalid/blob", c)
	}
	res, err := follow("https://" + host + "/blob?sig=fixture")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registryBody(res, 100); err == nil || !strings.Contains(err.Error(), "rate limited") {
		t.Fatal("CDN 429 not surfaced")
	}
	for _, location := range []string{"https://" + host + "/another", "https://STRESS-CDN.example.invalid:443/blob"} {
		if res, err := follow(location); err == nil {
			res.Body.Close()
			t.Fatal("CDN cooldown bypassed")
		} else if !strings.Contains(err.Error(), "cooldown active") {
			t.Fatal(err)
		}
	}
	if requests.Load() != 1 {
		t.Fatal("rate-limited CDN contacted again")
	}
	res, err = follow("https://other-cdn.example.invalid/blob")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if requests.Load() != 2 {
		t.Fatal("unrelated CDN suppressed")
	}
}
