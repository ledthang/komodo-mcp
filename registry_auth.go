package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

var errRegistryAuthDenied = errors.New("registry denied anonymous access")

type registryCredential struct {
	host, username, password string
}

type registryCredentials map[string]registryCredential

func (a registryCredential) valid() bool {
	if a == (registryCredential{}) {
		return true
	}
	return len(a.host) <= 253 && registryHost.MatchString(a.host) &&
		a.host != "docker.io" && validCredential(a.username) &&
		!strings.Contains(a.username, ":") && validCredential(a.password)
}

// JSON object with exact host keys. Reject duplicates instead of silently
// overwriting credentials. No secret values appear in diagnostics.
func parseRegistryCredentials(raw string, legacy registryCredential) (registryCredentials, error) {
	deny := errors.New("invalid registry credentials")
	out := registryCredentials{}
	if !legacy.valid() || len(raw) > 8192 {
		return nil, deny
	}
	if raw == "" {
		if legacy.host != "" {
			out[legacy.host] = legacy
		}
		return out, nil
	}
	if legacy != (registryCredential{}) {
		return nil, deny
	}
	d := json.NewDecoder(strings.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, deny
	}
	for d.More() {
		key, err := d.Token()
		host, ok := key.(string)
		if err != nil || !ok || len(out) >= 16 {
			return nil, deny
		}
		if _, exists := out[host]; exists {
			return nil, deny
		}
		var value struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		d.DisallowUnknownFields()
		if d.Decode(&value) != nil {
			return nil, deny
		}
		a := registryCredential{host: host, username: value.Username, password: value.Password}
		if host == "" || !a.valid() {
			return nil, deny
		}
		out[host] = a
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return nil, deny
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, deny
	}
	return out, nil
}

func registryCredentialFromHeaders(h http.Header) registryCredential {
	return registryCredential{host: h.Get("X-Registry-Host"), username: h.Get("X-Registry-Username"), password: h.Get("X-Registry-Password")}
}

func registryCredentialsFromHeaders(h http.Header) registryCredentials {
	auth, _ := parseRegistryCredentials(h.Get("X-Registry-Auth"), registryCredentialFromHeaders(h))
	return auth
}

func validRegistryHeaders(h http.Header) bool {
	count := 0
	for _, name := range []string{"X-Registry-Host", "X-Registry-Username", "X-Registry-Password"} {
		values := h.Values(name)
		if len(values) == 0 {
			continue
		}
		if len(values) != 1 || !validCredential(values[0]) {
			return false
		}
		count++
	}
	raw := h.Values("X-Registry-Auth")
	if len(raw) > 1 || (len(raw) == 1 && (raw[0] == "" || count != 0)) || (count != 0 && count != 3) {
		return false
	}
	_, err := parseRegistryCredentials(h.Get("X-Registry-Auth"), registryCredentialFromHeaders(h))
	return err == nil
}

// Wildcard is not permission to send credentials. Only an explicitly trusted
// exact host may receive credentials, never aliases or foreign token realms.
func (c registryClient) authFor(host string) bool {
	a, ok := c.auth[host]
	return ok && a.host == host && c.allowed[host] && a.valid()
}

func (c registryClient) getResource(ctx context.Context, uri, accept, host, path string) (*http.Response, error) {
	res, err := c.get(ctx, uri, accept, "")
	if err != nil || res.StatusCode != http.StatusUnauthorized {
		return res, err
	}
	challenge := res.Header.Get("WWW-Authenticate")
	res.Body.Close()
	scheme, _, _ := strings.Cut(strings.TrimSpace(challenge), " ")
	if c.authFor(host) {
		if strings.EqualFold(scheme, "Basic") {
			// Initial anonymous request already failed. No additional Basic
			// anonymous retry is necessary after rejected credentials.
			return c.getAuthorized(ctx, uri, accept, "", true)
		}
		token, err := c.token(ctx, challenge, host, path)
		if err == nil {
			res, err = c.get(ctx, uri, accept, token)
			if err != nil || (res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden) {
				return res, err
			}
			res.Body.Close()
		} else if !errors.Is(err, errRegistryAuthDenied) {
			return nil, err
		}
		// Credentials rejected: try anonymous token exchange once. Never
		// downgrade TLS or retry rate limits, transport or integrity errors.
		c.auth = nil
	}
	token, err := c.token(ctx, challenge, host, path)
	if err != nil {
		return nil, err
	}
	return c.get(ctx, uri, accept, token)
}
