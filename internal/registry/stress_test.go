package registry

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func stressClient(t testing.TB, handler http.HandlerFunc) (Client, string) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "https://")
	c, err := newRegistryClient(host)
	if err != nil {
		t.Fatal(err)
	}
	c.http.Transport = srv.Client().Transport
	t.Cleanup(c.http.CloseIdleConnections)
	t.Cleanup(func() {
		registryCooldowns.mu.Lock()
		delete(registryCooldowns.until, host)
		registryCooldowns.mu.Unlock()
	})
	return c, host
}

func stressRow(host, tag, recorded string) map[string]any {
	return map[string]any{"image": host + "/org/app:" + tag, "image_digests": []any{host + "/org/app@" + recorded}}
}

func stressDigest(body string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(body)))
}

func TestRegistryConcurrentBatches(t *testing.T) {
	body := indexFixture("sha256:" + strings.Repeat("a", 64))
	var active, peak, requests atomic.Int64
	c, host := stressClient(t, func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		requests.Add(1)
		if r.Header.Get("X-Api-Key") != "" || r.Header.Get("X-Api-Secret") != "" {
			t.Error("Core credentials reached registry")
		}
		select {
		case <-time.After(5 * time.Millisecond):
			fmt.Fprint(w, body)
		case <-r.Context().Done():
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for caller := range 2 {
		for target := range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				out, err := c.Check(ctx, stressRow(host, fmt.Sprintf("caller%d-target%d", caller, target), stressDigest(body)), Platform{OS: "linux", Architecture: "arm64"})
				if err != nil || out["status"] != "same_content" {
					t.Errorf("unexpected check result: %v, %v", out, err)
				}
			}()
		}
	}
	wg.Wait()
	if requests.Load() != 32 || peak.Load() != 2 || len(registrySlots) != 0 {
		t.Fatalf("requests=%d peak=%d slots=%d", requests.Load(), peak.Load(), len(registrySlots))
	}
}

func TestRegistryBatchCancellationAndRecovery(t *testing.T) {
	body := indexFixture("sha256:" + strings.Repeat("a", 64))
	entered := make(chan struct{}, 16)
	var slowRequests atomic.Int64
	c, host := stressClient(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/slow") {
			slowRequests.Add(1)
			entered <- struct{}{}
			<-r.Context().Done()
			return
		}
		fmt.Fprint(w, body)
	})
	platform := Platform{OS: "linux", Architecture: "arm64"}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	// One completed target and fifteen queued/slow targets in a 16-target workload.
	out, err := c.Check(ctx, stressRow(host, "fast", stressDigest(body)), platform)
	if err != nil || out["status"] != "same_content" {
		t.Fatal("fast target failed")
	}
	var wg sync.WaitGroup
	for range 15 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := c.Check(ctx, stressRow(host, "slow", stressDigest(body)), platform)
			if err != nil || result["status"] != "unknown" || result["reason"] == nil {
				t.Errorf("canceled result: %v, %v", result, err)
			}
		}()
	}
	for range 2 {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("slow requests did not occupy both slots")
		}
	}
	cancel()
	wg.Wait()
	if slowRequests.Load() != 2 || len(registrySlots) != 0 {
		t.Fatalf("cancellation leaked requests or slots: %d %d", slowRequests.Load(), len(registrySlots))
	}
	short, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	out, err = c.Check(short, stressRow(host, "fast", stressDigest(body)), platform)
	if err != nil || out["reason"] != "insufficient registry batch deadline" {
		t.Fatalf("short deadline not respected: %v %v", out, err)
	}
	recovered, stopRecovery := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopRecovery()
	out, err = c.Check(recovered, stressRow(host, "fast", stressDigest(body)), platform)
	if err != nil || out["status"] != "same_content" {
		t.Fatalf("slot recovery failed: %v %v", out, err)
	}
}

func TestRegistryCacheAndMutableTagFreshness(t *testing.T) {
	one := indexFixture("sha256:" + strings.Repeat("a", 64))
	two := indexFixture("sha256:" + strings.Repeat("b", 64))
	var requests atomic.Int64
	var changed atomic.Bool
	c, host := stressClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if strings.HasSuffix(r.URL.Path, "/latest") && changed.Load() {
			fmt.Fprint(w, two)
			return
		}
		fmt.Fprint(w, one)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pinned := imageRef{host: host, path: "org/app", selector: stressDigest(one)}
	t.Cleanup(func() {
		immutableManifests.mu.Lock()
		delete(immutableManifests.items, pinned)
		immutableManifests.mu.Unlock()
	})
	for range 2 {
		m, err := c.fetch(ctx, pinned)
		if err != nil || m.digest != pinned.selector {
			t.Fatalf("immutable fetch: %v %v", m, err)
		}
	}
	if requests.Load() != 1 {
		t.Fatal("immutable metadata was not cached")
	}
	tag := imageRef{host: host, path: pinned.path, selector: "latest"}
	m, err := c.fetch(ctx, tag)
	if err != nil || m.digest != stressDigest(one) {
		t.Fatal("initial mutable tag incorrect")
	}
	changed.Store(true)
	m, err = c.fetch(ctx, tag)
	if err != nil || m.digest != stressDigest(two) || requests.Load() != 3 {
		t.Fatal("mutable tag response was cached")
	}
	c.auth = registryCredentials{host: {host: host, username: "fixture-reader", password: "fixture-secret"}}
	if !c.authFor(host) {
		t.Fatal("invalid authenticated fixture")
	}
	for range 2 {
		if _, err := c.fetch(ctx, pinned); err != nil {
			t.Fatal(err)
		}
	}
	if requests.Load() != 5 {
		t.Fatal("authenticated registry reused shared cache")
	}
}

func TestRegistryRateLimitConcurrentSuppression(t *testing.T) {
	var requests atomic.Int64
	c, host := stressClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ref := imageRef{host: host, path: "org/app", selector: "latest"}
	if _, err := c.fetch(ctx, ref); err == nil || !strings.Contains(err.Error(), "rate limited") || requests.Load() != 1 {
		t.Fatal("429 retried or not returned")
	}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			target := ref
			target.path = fmt.Sprintf("org/app%d", i)
			if _, err := c.fetch(ctx, target); err == nil || !strings.Contains(err.Error(), "cooldown active") {
				t.Errorf("cooldown ignored: %v", err)
			}
		}()
	}
	wg.Wait()
	if requests.Load() != 1 {
		t.Fatal("rate limited host contacted again")
	}
}

func TestMetadataCacheConcurrentBounds(t *testing.T) {
	for _, limit := range []int{32, 256} {
		cache := metadataCache[int, string]{limit: limit, ttl: time.Minute}
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range 128 {
					key := i*128 + j
					cache.put(key, "fixture")
					cache.get(key)
				}
			}()
		}
		wg.Wait()
		if len(cache.items) != limit {
			t.Fatalf("cache entries %d, limit %d", len(cache.items), limit)
		}
		// Expire every remaining entry without sleeping.
		for key, value := range cache.items {
			value.until = time.Now().Add(-time.Second)
			cache.items[key] = value
		}
		for key := range cache.items {
			if _, ok := cache.get(key); ok {
				t.Fatal("expired cache hit")
			}
		}
		if len(cache.items) != 0 {
			t.Fatal("expired entries not removed")
		}
	}
	var cooldown cooldownTable
	now := time.Now()
	for i := range 256 {
		cooldown.record(fmt.Sprintf("fixture-%d.invalid", i), "120", now)
	}
	if len(cooldown.until) != 128 {
		t.Fatal("cooldown bound exceeded")
	}
	cooldown.record("new.invalid", "120", now.Add(121*time.Second))
	if len(cooldown.until) != 1 {
		t.Fatal("expired cooldowns were not reclaimed")
	}
}

func BenchmarkRegistryBatch16(b *testing.B) {
	body := indexFixture("sha256:" + strings.Repeat("a", 64))
	var requests atomic.Int64
	c, host := stressClient(b, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, body)
	})
	row := stressRow(host, "latest", stressDigest(body))
	platform := Platform{OS: "linux", Architecture: "arm64"}
	b.ReportAllocs()
	for b.Loop() {
		var wg sync.WaitGroup
		for range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				out, err := c.Check(context.Background(), row, platform)
				if err != nil || out["status"] != "same_content" {
					b.Errorf("unexpected benchmark result: %v %v", out, err)
				}
			}()
		}
		wg.Wait()
	}
	b.ReportMetric(float64(requests.Load())/float64(b.N), "requests/batch")
}
