package server

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/ledthang/komodo-mcp/internal/core"
	"github.com/ledthang/komodo-mcp/internal/registry"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

type registryProbeFunc func(context.Context, map[string]any, registry.Platform) (map[string]any, error)

func (f registryProbeFunc) Check(ctx context.Context, row map[string]any, platform registry.Platform) (map[string]any, error) {
	return f(ctx, row, platform)
}

func TestRegistryBatch16IndependentCoreAuthorization(t *testing.T) {
	var reads, probes atomic.Int64
	var revoked atomic.Bool
	upstream := fakeCore(t, func(w http.ResponseWriter, r *http.Request, q wireRequest) {
		reads.Add(1)
		key := r.Header.Get("X-Api-Key")
		if q.Type != "ListStackServices" || r.Header.Get("X-Api-Secret") != "secret-"+key {
			t.Error("wrong Core RPC or caller credentials")
		}
		if key == "denied" || (key == "allowed" && revoked.Load()) || q.Params["stack"] == "denied-target" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode([]object{{"service": "web", "image": "registry.example.invalid/org/app:latest"}})
	})
	// Simulate a warm shared metadata cache: even a zero-cost probe must
	// never execute until the individual caller passes the Core service read.
	probe := registryProbeFunc(func(_ context.Context, _ map[string]any, _ registry.Platform) (map[string]any, error) {
		probes.Add(1)
		return object{"status": "same_content"}, nil
	})
	keys := make([]string, 16)
	for i := range keys {
		keys[i] = fmt.Sprintf("target-%d", i)
	}
	keys[7] = "denied-target"
	check := func(key string) report {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		c := core.Client{Address: upstream.URL, Key: key, Secret: "secret-" + key}
		return batch(ctx, keys, func(ctx context.Context, target string) (any, error) {
			return registryCheckOne(ctx, c, probe, registryInput{Stack: target, Service: "web", OS: "linux", Architecture: "amd64"})
		})
	}
	allowed := check("allowed")
	if allowed.Complete || len(allowed.Results) != 16 || probes.Load() != 15 {
		t.Fatal("warm cache setup or partial batch failed")
	}
	var wg sync.WaitGroup
	var a, b report
	wg.Add(2)
	go func() { defer wg.Done(); a = check("allowed") }()
	go func() { defer wg.Done(); b = check("denied") }()
	wg.Wait()
	for i, target := range keys {
		if a.Results[i].Target != target || b.Results[i].Target != target {
			t.Fatal("batch result order changed")
		}
		if i == 7 {
			if a.Results[i].Error != "Core access denied" {
				t.Fatal("partial batch denied target lost")
			}
		} else if a.Results[i].Error != "" || a.Results[i].Data.(object)["status"] != "same_content" {
			t.Fatal("allowed target lost")
		}
		if b.Results[i].Error != "Core access denied" || b.Results[i].Data != nil {
			t.Fatal("denied caller received cached evidence")
		}
	}
	if a.Complete || b.Complete || reads.Load() != 48 || probes.Load() != 30 {
		t.Fatalf("unexpected independent authorization counts: %d %d", reads.Load(), probes.Load())
	}
	revoked.Store(true)
	r := check("allowed")
	for _, row := range r.Results {
		if row.Error != "Core access denied" || row.Data != nil {
			t.Fatal("revoked caller received evidence")
		}
	}
	if r.Complete || reads.Load() != 64 || probes.Load() != 30 {
		t.Fatal("revoked caller bypassed Core authorization")
	}
}
