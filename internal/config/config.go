package config

import (
	"errors"
	"net/url"
	"strings"
)

// Settings contains process configuration, never caller credentials.
type Settings struct {
	Address      string
	Listen       string
	Writes       bool
	RegistryPath string
}

func Load(getenv func(string) string) (Settings, error) {
	s := Settings{
		Address:      strings.TrimRight(getenv("KOMODO_ADDRESS"), "/"),
		Listen:       getenv("KOMODO_LISTEN"),
		Writes:       getenv("KOMODO_ENABLE_WRITES") == "true",
		RegistryPath: getenv("KOMODO_REGISTRY_CONFIG"),
	}
	u, err := url.Parse(s.Address)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return Settings{}, errors.New("invalid KOMODO_ADDRESS")
	}
	return s, nil
}

func ValidCredential(s string) bool {
	return len(s) <= 1024 && s != "" && s == strings.TrimSpace(s) && !strings.ContainsAny(s, ",\r\n")
}
