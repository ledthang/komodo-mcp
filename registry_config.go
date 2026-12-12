package main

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
var configuredRegistryAuth registryCredentials

var registryEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

type registryConfig struct {
	Registries map[string]struct {
		Username    string `yaml:"username"`
		PasswordEnv string `yaml:"password_env"`
	} `yaml:"registries"`
}

func loadRegistryConfig(path string) (registryCredentials, error) {
	if path == "" {
		return nil, nil
	}
	deny := errors.New("invalid registry configuration")
	file, err := os.Open(path)
	if err != nil {
		return nil, deny
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 32769))
	if err != nil || len(data) > 32768 {
		return nil, deny
	}
	return parseRegistryConfig(data, os.Getenv)
}

func parseRegistryConfig(data []byte, getenv func(string) string) (registryCredentials, error) {
	deny := errors.New("invalid registry configuration")
	var cfg registryConfig
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if d.Decode(&cfg) != nil || len(cfg.Registries) > 32 {
		return nil, deny
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, deny
	}
	out := registryCredentials{}
	for host, entry := range cfg.Registries {
		if len(host) > 253 || !registryHost.MatchString(host) || host == "docker.io" ||
			!validCredential(entry.Username) || bytes.ContainsRune([]byte(entry.Username), ':') ||
			!registryEnvName.MatchString(entry.PasswordEnv) {
			return nil, deny
		}
		password := getenv(entry.PasswordEnv)
		if password == "" {
			continue // missing secret is anonymous-only
		}
		a := registryCredential{host: host, username: entry.Username, password: password}
		if !a.valid() {
			return nil, deny
		}
		out[host] = a
	}
	return out, nil
}
