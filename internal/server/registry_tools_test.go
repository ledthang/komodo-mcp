package server

import (
	"fmt"
	"github.com/ledthang/komodo-mcp/internal/registry"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestRegistryProbeRequiresCoreReadAndExactService(t *testing.T) {
	enableRegistryFixture(t)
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

func TestRegistryBatchScopeAndUnknown(t *testing.T) {
	enableRegistryFixture(t)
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

func enableRegistryFixture(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "registries.yaml")
	if err := os.WriteFile(path, []byte("registries:\n  docker.io: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := registry.Configure(path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.Configure("") })
}
