package registry

import (
	"net/url"
	"testing"
)

func TestConfigRedirectURL(t *testing.T) {
	base, _ := url.Parse("https://ghcr.io/v2/example/blobs/sha256:abc")
	for _, loc := range []string{"https://cdn.example.com/blob?sig=abc", "/blob?sig=abc"} {
		if _, err := configRedirectURL(base, loc); err != nil {
			t.Fatal(err)
		}
	}
	for _, loc := range []string{"", "http://cdn.example.com/blob", "https://user:pass@cdn.example.com/blob", "https://cdn.example.com:8443/blob", "https://cdn.example.com/blob#fragment"} {
		if _, err := configRedirectURL(base, loc); err == nil {
			t.Errorf("accepted unsafe redirect %q", loc)
		}
	}
}
