package registry

import (
	"context"
	"net/netip"
	"testing"
)

func TestWildcardRegistryAddressPolicy(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.6.10.1", "169.254.169.254", "100.64.1.2", "192.168.1.1", "172.16.0.1", "198.18.0.1", "192.0.2.1", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2002:0a00:1::1", "2001:db8::1"} {
		if publicRegistryIP(netip.MustParseAddr(s)) {
			t.Errorf("accepted non-public address %s", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700::1111"} {
		if !publicRegistryIP(netip.MustParseAddr(s)) {
			t.Errorf("rejected public address %s", s)
		}
	}
	c, err := newRegistryClient("*,registry.example:5443")
	if err != nil || !c.allowed["*"] || !c.allowed["registry.example:5443"] {
		t.Fatal("wildcard and explicit host configuration rejected")
	}
	for _, address := range []string{"127.0.0.1:443", "169.254.169.254:443", "8.8.8.8:8443"} {
		conn, err := registryTransport(c.allowed).DialContext(context.Background(), "tcp", address)
		if conn != nil {
			conn.Close()
		}
		if err == nil {
			t.Fatalf("unexpected connection to %s", address)
		}
	}
}
