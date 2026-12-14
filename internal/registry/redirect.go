package registry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"
)

// Only config blobs use redirects. A separate transport enforces public DNS/IP
// checks even for explicitly trusted private registry hosts. No credentials,
// cookies or referrer are forwarded. The caller verifies the final blob digest.
func followConfigRedirects(ctx context.Context, res *http.Response, origin string) (*http.Response, error) {
	client := &http.Client{
		Transport: registryTransport(map[string]bool{"*": true}),
		Timeout:   8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()
	return followConfigRedirectsWithClient(ctx, res, origin, client)
}

func followConfigRedirectsWithClient(ctx context.Context, res *http.Response, origin string, client *http.Client) (*http.Response, error) {
	base, err := url.Parse(origin)
	if err != nil {
		res.Body.Close()
		return nil, errors.New("invalid blob origin")
	}
	for hops := 0; res.StatusCode == 301 || res.StatusCode == 302 || res.StatusCode == 303 || res.StatusCode == 307 || res.StatusCode == 308; hops++ {
		location := res.Header.Get("Location")
		res.Body.Close()
		if hops >= 3 {
			return nil, errors.New("blob redirect limit exceeded")
		}
		next, err := configRedirectURL(base, location)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next.String(), nil)
		if err != nil {
			return nil, errors.New("invalid blob redirect request")
		}
		if err := registryCooldowns.check(next.Host, time.Now()); err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/octet-stream")
		res, err = client.Do(req)
		if err != nil {
			return nil, redirectDiagnostic(err)
		}
		if res.StatusCode == http.StatusTooManyRequests {
			registryCooldowns.record(next.Host, res.Header.Get("Retry-After"), time.Now())
		}
		base = next
	}
	return res, nil
}

func configRedirectURL(base *url.URL, location string) (*url.URL, error) {
	if location == "" || len(location) > 8192 {
		return nil, errors.New("invalid blob redirect location")
	}
	next, err := base.Parse(location)
	if err != nil || next.Scheme != "https" || next.Hostname() == "" || next.User != nil || next.Fragment != "" || (next.Port() != "" && next.Port() != "443") {
		return nil, errors.New("unsafe blob redirect destination")
	}
	return next, nil
}

func redirectDiagnostic(err error) error {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var network net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("blob redirect deadline exceeded")
	case errors.Is(err, context.Canceled):
		return errors.New("blob redirect canceled")
	case errors.Is(err, errRegistryPrivate):
		return errors.New("blob redirect blocked: non-public DNS answer")
	case errors.Is(err, errRegistryConnect):
		return errors.New("blob redirect connection failed")
	case errors.Is(err, errRegistryDNS), errors.As(err, &dns):
		return errors.New("blob redirect DNS failure")
	case errors.As(err, &cert), errors.As(err, &unknown):
		return errors.New("blob redirect TLS certificate verification failed")
	case errors.As(err, &network) && network.Timeout():
		return errors.New("blob redirect network timeout")
	default:
		// Do not return URL errors: signed CDN queries are credentials.
		return errors.New("blob redirect transport or destination policy failed")
	}
}
