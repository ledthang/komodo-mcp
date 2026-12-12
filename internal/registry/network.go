package registry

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

var (
	errRegistryDNS     = errors.New("registry DNS resolution failed")
	errRegistryPrivate = errors.New("registry resolved to non-public address")
	errRegistryConnect = errors.New("registry connection failed")
)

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
				return nil, errRegistryDNS
			}
			for _, ip := range ips {
				if !publicRegistryIP(ip) {
					return nil, errRegistryPrivate
				}
			}
			return dialPublicRegistry(ctx, dialer, network, port, ips)
		},
		TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout:     30 * time.Second,
		MaxIdleConns:        8,
		ForceAttemptHTTP2:   true,
	}
}

// Race validated IPv4 and IPv6 addresses rather than exhausting the timeout
// on one unreachable address family. Every address was checked before dialing.
func dialPublicRegistry(ctx context.Context, dialer *net.Dialer, network, port string, ips []netip.Addr) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		conn net.Conn
	}
	results := make(chan outcome)
	var v4, v6 []netip.Addr
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			v4 = append(v4, ip.Unmap())
		} else {
			v6 = append(v6, ip)
		}
	}
	groups := 0
	for _, family := range [][]netip.Addr{v4, v6} {
		if len(family) == 0 {
			continue
		}
		groups++
		go func(addresses []netip.Addr) {
			for _, ip := range addresses {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					select {
					case results <- outcome{conn: conn}:
					case <-ctx.Done():
						conn.Close()
					}
					return
				}
				if ctx.Err() != nil {
					return
				}
			}
			select {
			case results <- outcome{}:
			case <-ctx.Done():
			}
		}(family)
	}
	for i := 0; i < groups; i++ {
		select {
		case result := <-results:
			if result.conn != nil {
				return result.conn, nil
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, errRegistryConnect
}
