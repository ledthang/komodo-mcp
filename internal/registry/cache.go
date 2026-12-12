package registry

import (
	"sync"
	"time"
)

// Only digest-addressed, verified anonymous registry metadata is cached.
// No Core data, credentials, mutable tag responses or failures are cached.
// The caller must independently authorize the stack read on every request.
type cacheEntry[V any] struct {
	value V
	until time.Time
}

type metadataCache[K comparable, V any] struct {
	mu    sync.Mutex
	items map[K]cacheEntry[V]
	limit int
	ttl   time.Duration
}

func (c *metadataCache[K, V]) get(key K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.items[key]
	if ok && time.Now().Before(entry.until) {
		return entry.value, true
	}
	delete(c.items, key)
	var zero V
	return zero, false
}

func (c *metadataCache[K, V]) put(key K, value V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items == nil {
		c.items = make(map[K]cacheEntry[V])
	}
	if _, exists := c.items[key]; !exists && len(c.items) >= c.limit {
		for k := range c.items {
			delete(c.items, k)
			break
		}
	}
	c.items[key] = cacheEntry[V]{value: value, until: time.Now().Add(c.ttl)}
}

type versionCacheKey struct {
	host, path, digest, os, arch, variant string
}

var immutableManifests = metadataCache[imageRef, manifest]{limit: 32, ttl: 10 * time.Minute}
var immutableVersions = metadataCache[versionCacheKey, versionEvidence]{limit: 256, ttl: 10 * time.Minute}
