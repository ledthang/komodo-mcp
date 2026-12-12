package registry

import (
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"

	"go.yaml.in/yaml/v3"
)

// Loaded once at startup and immutable thereafter. Registry credentials are
// operator-owned, not MCP caller credentials.
var configuredRegistryPolicy registryPolicy

type registryPolicy struct {
	hosts []string
	auth  registryCredentials
}

var registryEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

type registryConfig struct {
	AllowPublic bool `yaml:"allow_public"`
	Registries  map[string]struct {
		Username    string `yaml:"username"`
		PasswordEnv string `yaml:"password_env"`
	} `yaml:"registries"`
}

func loadRegistryConfig(path string) (registryPolicy, error) {
	if path == "" {
		return registryPolicy{}, nil
	}
	deny := errors.New("invalid registry configuration")
	file, err := os.Open(path)
	if err != nil {
		return registryPolicy{}, deny
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 32769))
	if err != nil || len(data) > 32768 {
		return registryPolicy{}, deny
	}
	return parseRegistryConfig(data, os.Getenv)
}

func parseRegistryConfig(data []byte, getenv func(string) string) (registryPolicy, error) {
	deny := errors.New("invalid registry configuration")
	var cfg registryConfig
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if d.Decode(&cfg) != nil || len(cfg.Registries) > 32 {
		return registryPolicy{}, deny
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return registryPolicy{}, deny
	}
	out := registryPolicy{auth: registryCredentials{}}
	if cfg.AllowPublic {
		out.hosts = append(out.hosts, "*")
	}
	for host, entry := range cfg.Registries {
		if len(host) > 253 || !registryHost.MatchString(host) {
			return registryPolicy{}, deny
		}
		out.hosts = append(out.hosts, host)
		if entry.Username == "" && entry.PasswordEnv == "" {
			continue
		}
		if host == "docker.io" || !validCredential(entry.Username) || bytes.ContainsRune([]byte(entry.Username), ':') ||
			!registryEnvName.MatchString(entry.PasswordEnv) {
			return registryPolicy{}, deny
		}
		password := getenv(entry.PasswordEnv)
		if password == "" {
			continue // missing secret is anonymous-only
		}
		a := registryCredential{host: host, username: entry.Username, password: password}
		if !a.valid() {
			return registryPolicy{}, deny
		}
		out.auth[host] = a
	}
	return out, nil
}

// Configure loads the process policy before serving requests.
func Configure(path string) error {
	policy, err := loadRegistryConfig(path)
	if err != nil {
		return err
	}
	configuredRegistryPolicy = policy
	_, err = New()
	return err
}
