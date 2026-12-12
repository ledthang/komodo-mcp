package registry

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/distribution/reference"
)

const manifestTypes = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"

var sha256Digest = regexp.MustCompile("^sha256:[a-f0-9]{64}$")
var registryHost = regexp.MustCompile("^[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?$")
var platformPart = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,31}$")
var bearerParam = regexp.MustCompile("(?:^|,)\\s*([a-zA-Z]+)=\"([^\"\\\\\\r\\n]*)\"\\s*")

type Client struct {
	allowed map[string]bool
	http    *http.Client
	auth    registryCredentials
}
type Platform struct {
	OS           string
	Architecture string
	Variant      string
}

type manifest struct {
	mediaType string
	digest    string
	children  []descriptor
	config    string
}
type descriptor struct {
	Digest    string `json:"digest"`
	MediaType string `json:"mediaType"`
	Platform  struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant,omitempty"`
	} `json:"platform"`
}
type imageRef struct{ host, path, selector string }

func parseImage(s string) (imageRef, error) {
	if len(s) > 512 {
		return imageRef{}, errors.New("image reference too long")
	}
	named, err := reference.ParseNormalizedNamed(s)
	if err != nil {
		return imageRef{}, errors.New("invalid configured image reference")
	}
	named = reference.TagNameOnly(named)
	ref := imageRef{host: reference.Domain(named), path: reference.Path(named)}
	if pinned, ok := named.(reference.Digested); ok {
		ref.selector = pinned.Digest().String()
	} else if tagged, ok := named.(reference.Tagged); ok {
		ref.selector = tagged.Tag()
	}
	if !registryHost.MatchString(ref.host) || ref.selector == "" {
		return imageRef{}, errors.New("unsupported image reference")
	}
	return ref, nil
}
func newRegistryClient(value string) (Client, error) {
	allowed := map[string]bool{}
	if strings.TrimSpace(value) != "" {
		for _, host := range strings.Split(value, ",") {
			host = strings.TrimSpace(host)
			if host != "*" && (!registryHost.MatchString(host) || len(host) > 253) {
				return Client{}, errors.New("invalid registry host policy")
			}
			allowed[host] = true
		}
	}
	return Client{allowed: allowed, http: &http.Client{Transport: registryTransport(allowed), Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func manifestMedia(s string) bool {
	switch s {
	case "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json":
		return true
	}
	return false
}
func indexMedia(s string) bool {
	switch s {
	case "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json":
		return true
	}
	return false
}
func New() (Client, error) {
	c, err := newRegistryClient(strings.Join(configuredRegistryPolicy.hosts, ","))
	if err != nil {
		return c, err
	}
	c.auth = configuredRegistryPolicy.auth
	return c, nil
}

func registryBody(res *http.Response, max int64) ([]byte, error) {
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		switch res.StatusCode {
		case 401, 403:
			return nil, errRegistryAuthDenied
		case 404:
			return nil, errors.New("manifest unavailable")
		case 429:
			return nil, rateLimitError(res.Header.Get("Retry-After"))
		case 502, 503, 504:
			return nil, errRegistryTransient
		default:
			return nil, fmt.Errorf("registry HTTP %d", res.StatusCode)
		}
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil {
		return nil, errRegistryRead
	}
	if int64(len(b)) > max {
		return nil, errors.New("registry response exceeds size limit")
	}
	return b, nil
}
func (c Client) get(ctx context.Context, uri, accept, token string) (*http.Response, error) {
	return c.getAuthorized(ctx, uri, accept, token, false)
}

func (c Client) getAuthorized(ctx context.Context, uri, accept, token string, basic bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, errors.New("invalid registry request")
	}
	if err := registryCooldowns.check(req.URL.Host, time.Now()); err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	if basic {
		if req.URL.Scheme != "https" || !c.authFor(req.URL.Host) {
			return nil, errors.New("registry credential destination denied")
		}
		credential := c.auth[req.URL.Host]
		req.SetBasicAuth(credential.username, credential.password)
	} else if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errRegistryRequest
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		registryCooldowns.record(req.URL.Host, resp.Header.Get("Retry-After"), time.Now())
	}
	return resp, nil
}
func (c Client) token(ctx context.Context, challenge, host, path string) (string, error) {
	deny := errors.New("registry anonymous token unavailable")
	if c.authFor(host) {
		deny = errors.New("registry authenticated token unavailable")
	}
	scheme, params, ok := strings.Cut(strings.TrimSpace(challenge), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", deny
	}
	values := map[string]string{}
	matches := bearerParam.FindAllStringSubmatch(params, -1)
	for _, m := range matches {
		key := strings.ToLower(m[1])
		if _, exists := values[key]; exists {
			return "", deny
		}
		values[key] = m[2]
	}
	u, err := url.Parse(values["realm"])
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery {
		return "", deny
	}
	if !registryRealmAllowed(host, u.Host) || (c.authFor(host) && u.Host != host) {
		return "", deny
	}
	q := url.Values{"scope": []string{"repository:" + path + ":pull"}}
	if s := values["service"]; s != "" {
		q.Set("service", s)
	}
	u.RawQuery = q.Encode()
	res, err := c.getAuthorized(ctx, u.String(), "application/json", "", c.authFor(host))
	if err != nil {
		return "", err
	}
	b, err := registryBody(res, 32*1024)
	if err != nil {
		return "", err
	}
	var data struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(b, &data) != nil {
		return "", deny
	}
	tok := data.Token
	if tok == "" {
		tok = data.AccessToken
	}
	if tok == "" || len(tok) > 8192 || strings.ContainsAny(tok, " \t\r\n") {
		return "", deny
	}
	return tok, nil
}
func (c Client) fetch(ctx context.Context, ref imageRef) (manifest, error) {
	if !c.allowed[ref.host] && !c.allowed["*"] {
		return manifest{}, errors.New("registry not on allowlist")
	}
	if !c.authFor(ref.host) && sha256Digest.MatchString(ref.selector) {
		if value, ok := immutableManifests.get(ref); ok {
			return value, nil
		}
	}
	value, err := retryRegistry(ctx, func() (manifest, error) { return c.fetchOnce(ctx, ref) })
	if err == nil && !c.authFor(ref.host) && sha256Digest.MatchString(ref.selector) {
		immutableManifests.put(ref, value)
	}
	return value, err
}

func (c Client) fetchOnce(ctx context.Context, ref imageRef) (manifest, error) {
	if !c.allowed[ref.host] && !c.allowed["*"] {
		return manifest{}, errors.New("registry not on allowlist")
	}
	host := ref.host
	if host == "docker.io" {
		host = "registry-1.docker.io"
	}
	u := url.URL{Scheme: "https", Host: host, Path: "/v2/" + ref.path + "/manifests/" + ref.selector}
	res, err := c.getResource(ctx, u.String(), manifestTypes, host, ref.path)
	if err != nil {
		return manifest{}, err
	}
	contentType, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	reported := res.Header.Get("Docker-Content-Digest")
	b, err := registryBody(res, 1024*1024)
	if err != nil {
		return manifest{}, err
	}
	actual := fmt.Sprintf("sha256:%x", sha256.Sum256(b))
	if (reported != "" && reported != actual) || (sha256Digest.MatchString(ref.selector) && actual != ref.selector) {
		return manifest{}, errors.New("registry manifest digest mismatch")
	}
	var payload struct {
		SchemaVersion int          `json:"schemaVersion"`
		MediaType     string       `json:"mediaType"`
		Manifests     []descriptor `json:"manifests"`
		Config        descriptor   `json:"config"`
	}
	if json.Unmarshal(b, &payload) != nil || payload.SchemaVersion != 2 {
		return manifest{}, errors.New("unsupported registry manifest")
	}
	if payload.MediaType == "" {
		payload.MediaType = contentType
	}
	if !indexMedia(payload.MediaType) && !manifestMedia(payload.MediaType) {
		return manifest{}, errors.New("unsupported registry manifest media type")
	}
	return manifest{mediaType: payload.MediaType, digest: actual, children: payload.Manifests, config: payload.Config.Digest}, nil
}
func (m manifest) platform(in Platform) (string, error) {
	if !indexMedia(m.mediaType) {
		return "", errors.New("single manifest does not verify platform")
	}
	matches := map[string]bool{}
	for _, child := range m.children {
		p := child.Platform
		if p.OS == in.OS && p.Architecture == in.Architecture && (in.Variant == "" || p.Variant == in.Variant) && manifestMedia(child.MediaType) && sha256Digest.MatchString(child.Digest) {
			matches[child.Digest] = true
		}
	}
	if len(matches) != 1 {
		return "", errors.New("requested platform missing or ambiguous")
	}
	for digest := range matches {
		return digest, nil
	}
	return "", errors.New("requested platform missing")
}

func (c Client) Enabled() bool { return len(c.allowed) != 0 }

func ValidPlatformPart(s string) bool { return platformPart.MatchString(s) }

func IsDigest(s string) bool { return sha256Digest.MatchString(s) }
