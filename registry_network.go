package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Wildcard access is limited to publicly routable addresses on HTTPS port 443.
// Explicitly configured hosts remain trusted operator exceptions.
var excludedRegistryNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func publicRegistryIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, prefix := range excludedRegistryNetworks {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func registryTransport(allowed map[string]bool) *http.Transport {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		// Never use an environment proxy: it could resolve the hostname again.
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, errors.New("invalid registry dial address")
			}
			explicit := allowed[host] && port == "443" || allowed[address]
			if allowed["docker.io"] && port == "443" && (host == "registry-1.docker.io" || host == "auth.docker.io") {
				explicit = true
			}
			if allowed["docker.n8n.io"] && port == "443" && host == "auth.docker.io" {
				explicit = true
			}
			if allowed["lscr.io"] && port == "443" && host == "ghcr.io" {
				explicit = true
			}
			if explicit {
				return dialer.DialContext(ctx, network, address)
			}
			if !allowed["*"] || port != "443" {
				return nil, errors.New("registry destination not permitted")
			}
			// Resolve once, reject mixed public/private answers, and dial the
			// approved literal address. TLS still verifies the original hostname.
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, errors.New("registry DNS resolution failed")
			}
			for _, ip := range ips {
				if !publicRegistryIP(ip) {
					return nil, errors.New("registry resolved to non-public address")
				}
			}
			for _, ip := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
			}
			return nil, errors.New("registry connection failed")
		},
		TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout:     30 * time.Second,
		MaxIdleConns:        8,
		ForceAttemptHTTP2:   true,
	}
}
