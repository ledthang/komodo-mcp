package registry

import (
	"testing"
	"time"
)

func TestRegistryCooldown(t *testing.T) {
	now := time.Now()
	var c cooldownTable
	c.record("registry.example", "120", now)
	if c.check("registry.example", now) == nil {
		t.Fatal("missing cooldown")
	}
	if c.check("other.example", now) != nil {
		t.Fatal("unrelated registry blocked")
	}
	if c.check("registry.example", now.Add(120*time.Second)) != nil {
		t.Fatal("expired cooldown")
	}
	if cooldownDuration("invalid", now) != 30*time.Second {
		t.Fatal("incorrect default")
	}
	if cooldownDuration("999999999", now) != 15*time.Minute {
		t.Fatal("incorrect cap")
	}
}
