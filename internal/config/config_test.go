package config

import "testing"

func TestLoad(t *testing.T) {
	for _, address := range []string{"", "ftp://example.com", "https://user:pass@example.com", "https://example.com?secret=x", "https://example.com#x"} {
		if _, err := Load(func(k string) string {
			if k == "KOMODO_ADDRESS" {
				return address
			}
			return ""
		}); err == nil {
			t.Errorf("accepted invalid address")
		}
	}
	values := map[string]string{"KOMODO_ADDRESS": "https://core.example.com/", "KOMODO_ENABLE_WRITES": "true", "KOMODO_REGISTRY_CONFIG": "/config/registries.yaml"}
	s, err := Load(func(k string) string { return values[k] })
	if err != nil || s.Address != "https://core.example.com" || !s.Writes || s.RegistryPath != "/config/registries.yaml" {
		t.Fatalf("unexpected settings: %v", err)
	}
}
