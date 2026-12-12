package main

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
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const manifestTypes = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"

var sha256Digest = regexp.MustCompile("^sha256:[a-f0-9]{64}$")
var registryHost = regexp.MustCompile("^[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?$")
var platformPart = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,31}$")
var bearerParam = regexp.MustCompile("(?:^|,)\\s*([a-zA-Z]+)=\"([^\"\\\\\\r\\n]*)\"\\s*")

type registryClient struct {
	allowed map[string]bool
	http    *http.Client
	auth    registryCredentials
}
type registryInput struct {
	Stack        string `json:"stack"`
	Service      string `json:"service"`
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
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
func newRegistryClient(value string) (registryClient, error) {
	allowed := map[string]bool{}
	if strings.TrimSpace(value) != "" {
		for _, host := range strings.Split(value, ",") {
			host = strings.TrimSpace(host)
			if host != "*" && (!registryHost.MatchString(host) || len(host) > 253) {
				return registryClient{}, errors.New("invalid registry host policy")
			}
			allowed[host] = true
		}
	}
	return registryClient{allowed: allowed, http: &http.Client{Transport: registryTransport(allowed), Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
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
func publicRegistry() (registryClient, error) {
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
func (c registryClient) get(ctx context.Context, uri, accept, token string) (*http.Response, error) {
	return c.getAuthorized(ctx, uri, accept, token, false)
}

func (c registryClient) getAuthorized(ctx context.Context, uri, accept, token string, basic bool) (*http.Response, error) {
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
func (c registryClient) token(ctx context.Context, challenge, host, path string) (string, error) {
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
func (c registryClient) fetch(ctx context.Context, ref imageRef) (manifest, error) {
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

func (c registryClient) fetchOnce(ctx context.Context, ref imageRef) (manifest, error) {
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
func (m manifest) platform(in registryInput) (string, error) {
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
func recordedDigest(row object, want imageRef) (string, error) {
	vals, _ := row["image_digests"].([]any)
	seen := map[string]bool{}
	for _, val := range vals {
		s, _ := val.(string)
		r, err := parseImage(s)
		if err == nil && r.host == want.host && r.path == want.path && sha256Digest.MatchString(r.selector) {
			seen[r.selector] = true
		}
	}
	if len(seen) != 1 {
		return "", errors.New("matching Core-recorded digest missing or ambiguous")
	}
	for digest := range seen {
		return digest, nil
	}
	return "", errors.New("Core-recorded digest missing")
}

func addRegistryTool(s *mcp.Server, c core) {
	registry, err := publicRegistry()
	if err != nil || len(registry.allowed) == 0 {
		return
	}
	readTool(s, "image_registry_check", "Check one exact readable stack service against an allowlisted registry. HTTPS metadata only; optional operator-configured host-bound registry credentials, no pull or Core key to registry. Platform is explicit.", func(ctx context.Context, _ *mcp.CallToolRequest, in registryInput) (*mcp.CallToolResult, object, error) {
		o, err := registryCheckOne(ctx, c, registry, in)
		return nil, o, err
	})
	readTool(s, "image_registry_check_batch", "Check 1-16 exact readable stack services against allowlisted registries; independent results; no pulls.", func(ctx context.Context, _ *mcp.CallToolRequest, in registryBatchInput) (*mcp.CallToolResult, report, error) {
		if len(in.Targets) < 1 || len(in.Targets) > 16 {
			return nil, report{}, errors.New("provide 1-16 registry targets")
		}
		keys := make([]string, 0, len(in.Targets))
		targets := map[string]registryInput{}
		for _, t := range in.Targets {
			if !validTarget(t.Stack) || !validTarget(t.Service) || !platformPart.MatchString(t.OS) || !platformPart.MatchString(t.Architecture) || (t.Variant != "" && !platformPart.MatchString(t.Variant)) {
				return nil, report{}, errors.New("invalid registry target")
			}
			key := fmt.Sprintf("%q:%q:%q:%q:%q", t.Stack, t.Service, t.OS, t.Architecture, t.Variant)
			if _, ok := targets[key]; ok {
				return nil, report{}, errors.New("duplicate registry target")
			}
			keys = append(keys, key)
			targets[key] = t
		}
		return nil, batch(ctx, keys, func(ctx context.Context, key string) (any, error) {
			return registryCheckOne(ctx, c, registry, targets[key])
		}), nil
	})
}

type registryBatchInput struct {
	Targets []registryInput `json:"targets"`
}

func registryCheckOne(ctx context.Context, c core, registry registryClient, in registryInput) (object, error) {
	if !validTarget(in.Stack) || !validTarget(in.Service) || !platformPart.MatchString(in.OS) || !platformPart.MatchString(in.Architecture) || (in.Variant != "" && !platformPart.MatchString(in.Variant)) {
		return nil, errors.New("provide an exact stack/service and valid os/architecture")
	}
	var rows []object
	if err := c.call(ctx, "/read/ListStackServices", object{"stack": in.Stack}, &rows); err != nil {
		return nil, err
	}
	var row object
	for _, r := range rows {
		if r["service"] == in.Service {
			if row != nil {
				return nil, errors.New("ambiguous service; no registry request sent")
			}
			row = r
		}
	}
	if row == nil {
		return nil, errors.New("service not visible; no registry request sent")
	}
	raw, _ := row["image"].(string)
	ref, err := parseImage(raw)
	if err != nil {
		return nil, err
	}
	out := object{"observed_at": time.Now().UTC(), "source": "anonymous_registry", "image": raw, "status": "unknown", "registry_digest": nil, "platform_digest": nil, "core_recorded_digest": nil}
	if registry.authFor(ref.host) {
		out["source"] = "registry_with_optional_auth"
	}
	if sha256Digest.MatchString(ref.selector) {
		out["reason"] = "image is digest-pinned; not a tag update check"
		return out, nil
	}
	// Registry traffic is separate from the Core RPC pool and never carries Core headers.
	select {
	case registrySlots <- struct{}{}:
		defer func() { <-registrySlots }()
	case <-ctx.Done():
		out["reason"] = "registry batch deadline reached before slot available"
		return out, nil
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < time.Second {
		out["reason"] = "insufficient registry batch deadline"
		return out, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 16*time.Second)
	defer cancel()
	current, err := registry.fetch(ctx, ref)
	if err != nil {
		out["reason"] = err.Error()
		return out, nil
	}
	out["registry_digest"] = current.digest
	out["registry_media_type"] = current.mediaType
	platform, pErr := current.platform(in)
	if pErr == nil {
		out["platform_digest"] = platform
	}
	recorded, err := recordedDigest(row, ref)
	if err != nil {
		out["reason"] = err.Error()
		return out, nil
	}
	out["core_recorded_digest"] = recorded
	if recorded == current.digest || (platform != "" && recorded == platform) {
		out["status"] = "same_content"
		return out, nil
	}
	if pErr != nil {
		out["reason"] = pErr.Error()
		return out, nil
	}
	ref.selector = recorded
	old, err := registry.fetch(ctx, ref)
	if err != nil {
		out["reason"] = "Core-recorded manifest not comparable: " + err.Error()
		return out, nil
	}
	oldPlatform, err := old.platform(in)
	if err != nil {
		out["reason"] = err.Error()
		return out, nil
	}
	out["core_recorded_platform_digest"] = oldPlatform
	out["status"] = "different_content"
	if oldPlatform == platform {
		out["status"] = "same_content"
	} else {
		registryVersionEvidence(ctx, registry, ref, in, oldPlatform, platform, out)
	}
	return out, nil
}

var registrySlots = make(chan struct{}, 2)
