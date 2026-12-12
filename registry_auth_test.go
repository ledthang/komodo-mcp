package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRegistryPrivateAuth(t *testing.T) {
	for _, scheme := range []string{"Basic", "Bearer"} {
		t.Run(scheme, func(t *testing.T) {
			var realm string
			body := indexFixture("sha256:" + strings.Repeat("1", 64))
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Api-Key") != "" || r.Header.Get("X-Api-Secret") != "" {
					t.Error("Core credentials leaked")
				}
				user, pass, basic := r.BasicAuth()
				if r.URL.Path == "/token" {
					if !basic || user != "reader" || pass != "fixture-token" || r.URL.Query().Get("scope") != "repository:org/app:pull" {
						w.WriteHeader(403)
						return
					}
					fmt.Fprint(w, "{\"token\":\"scoped-token\"}")
					return
				}
				if scheme == "Basic" && basic && user == "reader" && pass == "fixture-token" || scheme == "Bearer" && r.Header.Get("Authorization") == "Bearer scoped-token" {
					w.Header().Set("Content-Type", idx)
					fmt.Fprint(w, body)
					return
				}
				if scheme == "Basic" {
					w.Header().Set("WWW-Authenticate", "Basic realm=\"fixture\"")
				} else {
					w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer realm=%q,service=\"fixture\"", realm))
				}
				w.WriteHeader(401)
			}))
			defer srv.Close()
			realm = srv.URL + "/token"
			host := strings.TrimPrefix(srv.URL, "https://")
			c, err := newRegistryClient(host)
			if err != nil {
				t.Fatal(err)
			}
			c.http.Transport = srv.Client().Transport
			c.auth = registryCredentials{host: {host: host, username: "reader", password: "fixture-token"}}
			ref, err := parseImage(host + "/org/app:latest")
			if err != nil {
				t.Fatal(err)
			}
			m, err := c.fetch(context.Background(), ref)
			if err != nil {
				t.Fatal(err)
			}
			ref.selector = m.digest
			if _, err := c.fetch(context.Background(), ref); err != nil {
				t.Fatal(err)
			}
			c.auth[host] = registryCredential{host: host, username: "reader", password: "wrong"}
			if _, err := c.fetch(context.Background(), ref); err == nil {
				t.Fatal("authenticated cache bypassed registry authorization")
			}
			c.auth = nil
			if _, err := c.fetch(context.Background(), ref); err == nil {
				t.Fatal("private digest exposed to anonymous caller")
			}
			c.auth = registryCredentials{host: {host: host, username: "reader", password: "fixture-token"}}
			c.allowed = map[string]bool{"*": true}
			if c.authFor(host) {
				t.Fatal("wildcard authorized credentials")
			}
		})
	}
}

func TestRegistryHeaderValidation(t *testing.T) {
	h := http.Header{}
	if !validRegistryHeaders(h) {
		t.Fatal("anonymous request rejected")
	}
	h.Set("X-Registry-Host", "registry.example")
	if validRegistryHeaders(h) {
		t.Fatal("partial credentials accepted")
	}
	h.Set("X-Registry-Username", "reader")
	h.Set("X-Registry-Password", "fixture-token")
	if !validRegistryHeaders(h) {
		t.Fatal("valid credentials rejected")
	}
	h.Add("X-Registry-Password", "duplicate")
	if validRegistryHeaders(h) {
		t.Fatal("duplicate credentials accepted")
	}
}

func TestMultiRegistryCredentials(t *testing.T) {
	raw := `{"registry.example":{"username":"one","password":"token-a"},"other.example:443":{"username":"two","password":"token-b"}}`
	auth, err := parseRegistryCredentials(raw, registryCredential{})
	if err != nil || len(auth) != 2 {
		t.Fatal("multi-registry parse failed")
	}
	c, err := newRegistryClient("registry.example,other.example:443,*")
	if err != nil {
		t.Fatal(err)
	}
	c.auth = auth
	if !c.authFor("registry.example") || !c.authFor("other.example:443") || c.authFor("other.example") || c.authFor("third.example") {
		t.Fatal("incorrect host matching")
	}
	if _, err := parseRegistryCredentials(`{"registry.example":{"username":"a","password":"b"},"registry.example":{"username":"c","password":"d"}}`, registryCredential{}); err == nil {
		t.Fatal("duplicate registry host accepted")
	}
	h := http.Header{}
	h.Set("X-Registry-Auth", raw)
	if !validRegistryHeaders(h) {
		t.Fatal("valid map rejected")
	}
	h.Set("X-Registry-Host", "registry.example")
	if validRegistryHeaders(h) {
		t.Fatal("mixed auth formats accepted")
	}
}

func TestRegistryAnonymousFallback(t *testing.T) {
	var realm string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if _, _, basic := r.BasicAuth(); basic {
				w.WriteHeader(401)
				return
			}
			fmt.Fprint(w, "{\"token\":\"public-token\"}")
			return
		}
		if r.Header.Get("Authorization") == "Bearer public-token" {
			w.Header().Set("Content-Type", idx)
			fmt.Fprint(w, indexFixture("sha256:"+strings.Repeat("1", 64)))
			return
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer realm=%q", realm))
		w.WriteHeader(401)
	}))
	defer srv.Close()
	realm = srv.URL + "/token"
	host := strings.TrimPrefix(srv.URL, "https://")
	c, err := newRegistryClient(host)
	if err != nil {
		t.Fatal(err)
	}
	c.http.Transport = srv.Client().Transport
	c.auth = registryCredentials{host: {host: host, username: "reader", password: "wrong"}}
	ref, err := parseImage(host + "/org/app:latest")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.fetch(context.Background(), ref); err != nil {
		t.Fatal("anonymous fallback failed:", err)
	}
}
