package main

import "testing"

func TestRegistryVersionChange(t *testing.T) {
	for _, tc := range []struct{ old, next, want string }{
		{"1.2.3", "1.2.4", "patch"},
		{"v1.2.3", "1.3.0", "minor"},
		{"1.2.3", "2.0.0", "major"},
		{"1.2.3", "1.2.3", "same_version"},
		{"1.2.3", "1.1.9", "downgrade"},
		{"1.2.3", "1.2.4-rc1", "unknown"},
		{"1.2.3", "latest", "unknown"},
		{"1.2.3", "1.2.4-ls123", "unknown"},
	} {
		if got := versionChange(tc.old, tc.next); got != tc.want {
			t.Errorf("%s -> %s: got %s want %s", tc.old, tc.next, got, tc.want)
		}
	}
}

func TestRegistryRealmPolicy(t *testing.T) {
	if !registryRealmAllowed("lscr.io", "ghcr.io") || registryRealmAllowed("lscr.io", "example.com") || registryRealmAllowed("example.com", "ghcr.io") {
		t.Fatal("unexpected realm policy")
	}
}
