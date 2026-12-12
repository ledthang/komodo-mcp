package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const idx = "application/vnd.oci.image.index.v1+json"
const img = "application/vnd.oci.image.manifest.v1+json"

func indexFixture(digests ...string) string {
	rows := []string{}
	for i, d := range digests {
		variant := ""
		if i > 0 {
			variant = fmt.Sprintf("v%d", i)
		}
		rows = append(rows, fmt.Sprintf("{\"mediaType\":%q,\"digest\":%q,\"platform\":{\"os\":\"linux\",\"architecture\":\"arm64\",\"variant\":%q}}", img, d, variant))
	}
	return fmt.Sprintf("{\"schemaVersion\":2,\"mediaType\":%q,\"manifests\":[%s]}", idx, strings.Join(rows, ","))
}
func TestRegistryPlatformDigestAndScope(t *testing.T) {
	one, two := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	good := indexFixture(one, two)
	var realm string
	var requests atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != "GET" || r.Header.Get("X-Api-Key") != "" || r.Header.Get("X-Api-Secret") != "" {
			t.Error("not an anonymous metadata read")
		}
		switch r.URL.Path {
		case "/token":
			if r.URL.Query().Get("scope") != "repository:org/app:pull" || r.Header.Get("Authorization") != "" {
				t.Error("unexpected token scope or auth")
			}
			fmt.Fprint(w, "{\"token\":\"anonymous-token\"}")
		case "/v2/org/app/manifests/latest":
			if r.Header.Get("Authorization") == "" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer realm=%q,service=\"test\",scope=\"repository:wrong:push\"", realm))
				w.WriteHeader(401)
				return
			}
			if r.Header.Get("Authorization") != "Bearer anonymous-token" {
				t.Error("wrong authorization")
			}
			w.Header().Set("Content-Type", idx)
			fmt.Fprint(w, good)
		case "/v2/org/app/manifests/forbidden":
			w.Header().Set("WWW-Authenticate", "Bearer realm=\"https://not-allowlisted.invalid/token\",service=\"foreign\"")
			w.WriteHeader(401)
		case "/v2/org/app/manifests/private":
			w.WriteHeader(403)
		case "/v2/org/app/manifests/limited":
			w.WriteHeader(429)
		case "/v2/org/app/manifests/mismatch":
			w.Header().Set("Docker-Content-Digest", one)
			fmt.Fprint(w, good)
		default:
			t.Errorf("unexpected registry path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	realm = srv.URL + "/token"
	host := strings.TrimPrefix(srv.URL, "https://")
	c, err := newRegistryClient(host)
	if err != nil {
		t.Fatal(err)
	}
	c.http.Transport = srv.Client().Transport
	ref, err := parseImage(host + "/org/app:latest")
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.fetch(context.Background(), ref)
	if err != nil || out.digest != fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(good))) || requests.Load() != 3 {
		t.Fatalf("unexpected manifest: %v (%v), requests=%d", out, err, requests.Load())
	}
	if _, err := out.platform(registryInput{OS: "linux", Architecture: "arm64"}); err == nil {
		t.Fatal("ambiguous platform accepted")
	}
	for _, tuple := range []struct{ tag, error string }{{"forbidden", "anonymous token unavailable"}, {"private", "denied anonymous access"}, {"mismatch", "digest mismatch"}, {"limited", "rate limited"}} {
		ref.selector = tuple.tag
		if _, err := c.fetch(context.Background(), ref); err == nil || !strings.Contains(err.Error(), tuple.error) {
			t.Errorf("%s: %v", tuple.tag, err)
		}
	}
	// A 429 must suppress subsequent requests to this host, not just retries.
	beforeCooldown := requests.Load()
	ref.selector = "latest"
	if _, err := c.fetch(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "cooldown active") || requests.Load() != beforeCooldown {
		t.Fatal("rate limited host was contacted during cooldown")
	}
	if v, err := out.platform(registryInput{OS: "linux", Architecture: "arm64", Variant: "v1"}); err != nil || v != two {
		t.Fatalf("wrong platform result %s %v", v, err)
	}
	before := requests.Load()
	c.allowed = map[string]bool{}
	if _, err := c.fetch(context.Background(), ref); err == nil || requests.Load() != before {
		t.Fatal("unconfigured registry made a request")
	}
}

func TestRegistryProbeRequiresCoreReadAndExactService(t *testing.T) {
	previous := configuredRegistryPolicy
	configuredRegistryPolicy = registryPolicy{hosts: []string{"docker.io"}}
	t.Cleanup(func() { configuredRegistryPolicy = previous })
	core := fakeCore(t, func(w http.ResponseWriter, r *http.Request, q wireRequest) {
		if q.Type != "ListStackServices" || q.Params["stack"] != "fixture" {
			t.Error("wrong Core scope")
		}
		if r.Header.Get("X-Api-Key") == "denied" {
			w.WriteHeader(403)
			return
		}
		fmt.Fprint(w, "[{\"service\":\"web\",\"image\":\"registry.example.invalid/team/app:1\"}]")
	})
	g := gateway(t, core.URL, false)
	args := object{"stack": "fixture", "service": "web", "os": "linux", "architecture": "amd64"}
	invoke(t, connect(t, g.URL, "denied"), "image_registry_check", args, true)
	read := connect(t, g.URL, "read")
	out := invoke(t, read, "image_registry_check", args, false)
	if out["status"] != "unknown" || out["reason"] != "registry not on allowlist" {
		t.Fatalf("wrong registry evidence: %v", out)
	}
	args["service"] = "other"
	invoke(t, read, "image_registry_check", args, true)
}

func TestNormalizesOnlyValidImageReferences(t *testing.T) {
	r, err := parseImage("alpine")
	if err != nil || r.host != "docker.io" || r.path != "library/alpine" || r.selector != "latest" {
		t.Fatalf("wrong Docker Hub normalization %v %v", r, err)
	}
	for _, s := range []string{"https://example.org/a:b", "registry.example/a/../b", "a%2fb", "a\\b", "a:b?token=secret"} {
		if _, err := parseImage(s); err == nil {
			t.Errorf("unexpectedly accepted invalid reference %q", s)
		}
	}
}

func TestRegistryBatchScopeAndUnknown(t *testing.T) {
	previous := configuredRegistryPolicy
	configuredRegistryPolicy = registryPolicy{hosts: []string{"docker.io"}}
	t.Cleanup(func() { configuredRegistryPolicy = previous })
	var requests atomic.Int64
	upstream := fakeCore(t, func(w http.ResponseWriter, r *http.Request, q wireRequest) {
		requests.Add(1)
		if q.Type != "ListStackServices" || r.Header.Get("X-Api-Key") != "scoped" {
			t.Error("unexpected Core request")
		}
		if q.Params["stack"] == "denied" {
			w.WriteHeader(403)
			return
		}
		fmt.Fprint(w, "[{\"service\":\"web\",\"image\":\"registry.example.invalid/team/app:1\"}]")
	})
	c := connect(t, gateway(t, upstream.URL, false).URL, "scoped")
	out := invoke(t, c, "image_registry_check_batch", object{"targets": []object{
		{"stack": "denied", "service": "web", "os": "linux", "architecture": "amd64"},
		{"stack": "allowed", "service": "web", "os": "linux", "architecture": "amd64"},
	}}, false)
	rows := out["results"].([]any)
	if out["complete"] != false || rows[0].(map[string]any)["error"] != "Core access denied" || rows[1].(map[string]any)["data"].(map[string]any)["status"] != "unknown" || requests.Load() != 2 {
		t.Fatal("batch permission or unknown evidence contract broken")
	}
}
