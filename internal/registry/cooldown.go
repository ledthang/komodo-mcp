package registry

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type cooldownTable struct {
	mu    sync.Mutex
	until map[string]time.Time
}

var registryCooldowns cooldownTable

// Bound the local suppression window and memory. No automatic quota retries.
func cooldownDuration(header string, now time.Time) time.Duration {
	delay := 30 * time.Second
	if n, err := strconv.ParseUint(header, 10, 32); err == nil {
		delay = time.Duration(n) * time.Second
	} else if when, err := http.ParseTime(header); err == nil {
		delay = when.Sub(now)
	}
	return max(time.Second, min(delay, 15*time.Minute))
}

// HTTPS default port and hostname case must not bypass suppression.
func cooldownHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ":443")
}

func (c *cooldownTable) record(host, header string, now time.Time) {
	host = cooldownHost(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.until == nil {
		c.until = make(map[string]time.Time)
	}
	for key, expiry := range c.until {
		if !expiry.After(now) {
			delete(c.until, key)
		}
	}
	if _, exists := c.until[host]; !exists && len(c.until) >= 128 {
		return
	}
	expiry := now.Add(cooldownDuration(header, now))
	if expiry.After(c.until[host]) {
		c.until[host] = expiry
	}
}

func (c *cooldownTable) check(host string, now time.Time) error {
	host = cooldownHost(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	if expiry := c.until[host]; expiry.After(now) {
		seconds := int64(expiry.Sub(now)/time.Second) + 1
		return fmt.Errorf("registry cooldown active; retry after %d seconds", seconds)
	}
	delete(c.until, host)
	return nil
}
