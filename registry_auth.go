package main

import (
	"context"
	"net/http"
	"strings"
)

type registryCredential struct {
	host, username, password string
}

func (a registryCredential) valid() bool {
	if a == (registryCredential{}) {
		return true
	}
	return len(a.host) <= 253 && registryHost.MatchString(a.host) &&
		a.host != "docker.io" && validCredential(a.username) &&
		!strings.Contains(a.username, ":") && validCredential(a.password)
}

func registryCredentialFromHeaders(h http.Header) registryCredential {
	return registryCredential{host: h.Get("X-Registry-Host"), username: h.Get("X-Registry-Username"), password: h.Get("X-Registry-Password")}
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
	return count == 0 || count == 3 && registryCredentialFromHeaders(h).valid()
}

// Wildcard is not permission to send credentials. Only an explicitly trusted
// exact host may receive credentials, never aliases or foreign token realms.
func (c registryClient) authFor(host string) bool {
	return c.auth.host != "" && c.auth.host == host && c.allowed[host] && c.auth.valid()
}

func (c registryClient) getResource(ctx context.Context, uri, accept, host, path string) (*http.Response, error) {
	res, err := c.get(ctx, uri, accept, "")
	if err != nil || res.StatusCode != http.StatusUnauthorized {
		return res, err
	}
	challenge := res.Header.Get("WWW-Authenticate")
	res.Body.Close()
	scheme, _, _ := strings.Cut(strings.TrimSpace(challenge), " ")
	if c.authFor(host) && strings.EqualFold(scheme, "Basic") {
		return c.getAuthorized(ctx, uri, accept, "", true)
	}
	token, err := c.token(ctx, challenge, host, path)
	if err != nil {
		return nil, err
	}
	return c.get(ctx, uri, accept, token)
}
