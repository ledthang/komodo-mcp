package main

import "testing"

func TestRegistryConfig(t *testing.T) {
	data := []byte("registries:\n  registry.example:\n    username: reader\n    password_env: TOKEN_A\n  other.example:443:\n    username: reader\n    password_env: TOKEN_B\n")
	auth, err := parseRegistryConfig(data, func(key string) string { return "fixture-" + key })
	if err != nil || len(auth) != 2 {
		t.Fatal("multi-registry config failed")
	}
	c, err := newRegistryClient("registry.example,other.example:443,*")
	if err != nil {
		t.Fatal(err)
	}
	c.auth = auth
	if !c.authFor("registry.example") || !c.authFor("other.example:443") || c.authFor("other.example") || c.authFor("third.example") {
		t.Fatal("incorrect host matching")
	}
	auth, err = parseRegistryConfig(data, func(string) string { return "" })
	if err != nil || len(auth) != 0 {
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
