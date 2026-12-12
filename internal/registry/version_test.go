package registry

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
		{"4.9.1.2", "4.9.1.3", "patch"},
		{"4.9.1.2", "4.10.0.0", "minor"},
		{"2026.12.1", "2027.1.0", "major"},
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

func TestResolvePublisherVersion(t *testing.T) {
	ls := imageRef{host: "lscr.io", path: "linuxserver/emby"}
	plex := imageRef{host: "ghcr.io", path: "hotio/plex"}
	ha := imageRef{host: "ghcr.io", path: "home-assistant/home-assistant"}
	for _, tc := range []struct {
		ref    imageRef
		labels map[string]string
		env    []string
		want   string
	}{
		{ls, map[string]string{"org.opencontainers.image.version": "4.9.1.2-ls42"}, nil, "4.9.1.2"},
		{plex, nil, []string{"PLEX_VERSION=1.42.2.10156-abcdef123"}, "1.42.2.10156"},
		{ha, map[string]string{"io.hass.version": "2026.12.1"}, nil, "2026.12.1"},
	} {
		got, err := resolveVersion(tc.ref, tc.labels, tc.env)
		if err != nil || got.Value != tc.want || got.Field == "" {
			t.Fatalf("unexpected version evidence: %v, %v", got, err)
		}
	}
	if _, err := resolveVersion(plex, nil, []string{"VERSION=1.2.3", "SECRET=abc"}); err == nil {
		t.Fatal("untrusted generic environment field accepted")
	}
}
