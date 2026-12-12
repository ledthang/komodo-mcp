package registry

import (
	"strings"
	"testing"
)

func TestRegistryConfig(t *testing.T) {
	data := []byte("allow_public: true\nregistries:\n  registry.example:\n    username: reader\n    password_env: TOKEN_A\n  other.example:443:\n    username: reader\n    password_env: TOKEN_B\n")
	auth, err := parseRegistryConfig(data, func(key string) string { return "fixture-" + key })
	if err != nil || len(auth.auth) != 2 || len(auth.hosts) != 3 {
		t.Fatal("multi-registry config failed")
	}
	c, err := newRegistryClient(strings.Join(auth.hosts, ","))
	if err != nil {
		t.Fatal(err)
	}
	c.auth = auth.auth
	if !c.authFor("registry.example") || !c.authFor("other.example:443") || c.authFor("other.example") || c.authFor("third.example") {
		t.Fatal("incorrect host matching")
	}
	auth, err = parseRegistryConfig(data, func(string) string { return "" })
	if err != nil || len(auth.auth) != 0 || len(auth.hosts) != 3 {
		t.Fatal("missing secret must use anonymous access")
	}
	for _, invalid := range []string{
		"registries:\n  registry.example:\n    username: reader\n    password: literal\n",
		"registries:\n  registry.example:\n    username: reader\n    password_env: TOKEN\n  registry.example:\n    username: reader\n    password_env: OTHER\n",
		"registries: {}\n---\nregistries: {}\n",
		"registries:\n  '*':\n    username: reader\n    password_env: TOKEN\n",
	} {
		if _, err := parseRegistryConfig([]byte(invalid), func(string) string { return "fixture" }); err == nil {
			t.Fatal("invalid config accepted")
		}
	}
}

func TestRegistryPolicy(t *testing.T) {
	policy, err := parseRegistryConfig([]byte("allow_public: false\nregistries:\n  registry.example: {}\n"), func(string) string { return "" })
	if err != nil || len(policy.hosts) != 1 || policy.hosts[0] != "registry.example" || len(policy.auth) != 0 {
		t.Fatal("anonymous explicit registry policy incorrect")
	}
	policy, err = loadRegistryConfig("")
	if err != nil || len(policy.hosts) != 0 {
		t.Fatal("missing config must disable registry access")
	}
}
