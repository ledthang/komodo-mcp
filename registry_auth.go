package main

import (
	"context"
	"errors"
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
