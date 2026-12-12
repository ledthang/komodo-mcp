package registry

import (
	"testing"
	"time"
)

func TestMetadataCacheBound(t *testing.T) {
	cache := metadataCache[string, string]{limit: 2, ttl: time.Minute}
	cache.put("a", "one")
	if v, ok := cache.get("a"); !ok || v != "one" {
		t.Fatal("cache miss")
	}
	cache.put("b", "two")
	cache.put("c", "three")
	if len(cache.items) != 2 {
		t.Fatal("cache exceeded bound")
	}
	expired := metadataCache[string, string]{limit: 1, ttl: -time.Second}
	expired.put("a", "one")
	if _, ok := expired.get("a"); ok {
		t.Fatal("expired cache hit")
	}
}
