package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

func registryRealmAllowed(host, realm string) bool {
	return host == realm ||
		((host == "registry-1.docker.io" || host == "docker.n8n.io") && realm == "auth.docker.io") ||
		(host == "lscr.io" && realm == "ghcr.io")
}

var stableVersion = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?$`)

func versionParts(s string) ([4]uint64, bool) {
	var out [4]uint64
	m := stableVersion.FindStringSubmatch(s)
	if m == nil {
		return out, false
	}
	for i := range out {
		if m[i+1] == "" {
			continue
		}
		n, err := strconv.ParseUint(m[i+1], 10, 64)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func versionChange(old, next string) string {
	a, ok := versionParts(old)
	b, good := versionParts(next)
	if !ok || !good {
		return "unknown"
	}
	for i, kind := range []string{"major", "minor", "patch", "patch"} {
		if b[i] < a[i] {
			return "downgrade"
		}
		if b[i] > a[i] {
			return kind
		}
	}
	return "same_version"
}

func (c registryClient) configVersion(ctx context.Context, ref imageRef, in registryInput, digest string) (versionEvidence, error) {
	if !c.allowed[ref.host] && !c.allowed["*"] {
		return versionEvidence{}, errors.New("registry not on allowlist")
	}
	key := versionCacheKey{ref.host, ref.path, digest, in.OS, in.Architecture, in.Variant}
	if sha256Digest.MatchString(digest) {
		if value, ok := immutableVersions.get(key); ok {
			return value, nil
		}
	}
	value, err := retryRegistry(ctx, func() (versionEvidence, error) { return c.configVersionOnce(ctx, ref, in, digest) })
	if err == nil && sha256Digest.MatchString(digest) {
		immutableVersions.put(key, value)
	}
	return value, err
}

func (c registryClient) configVersionOnce(ctx context.Context, ref imageRef, in registryInput, digest string) (versionEvidence, error) {
	ref.selector = digest
	m, err := c.fetchOnce(ctx, ref)
	if err != nil {
		return versionEvidence{}, err
	}
	if !manifestMedia(m.mediaType) || !sha256Digest.MatchString(m.config) {
		return versionEvidence{}, errors.New("image config digest unavailable")
	}
	host := ref.host
	if host == "docker.io" {
		host = "registry-1.docker.io"
	}
	u := url.URL{Scheme: "https", Host: host, Path: "/v2/" + ref.path + "/blobs/" + m.config}
	res, err := c.get(ctx, u.String(), "application/octet-stream", "")
	if err != nil {
		return versionEvidence{}, err
	}
	if res.StatusCode == http.StatusUnauthorized {
		challenge := res.Header.Get("WWW-Authenticate")
		res.Body.Close()
		token, err := c.token(ctx, challenge, host, ref.path)
		if err != nil {
			return versionEvidence{}, err
		}
		res, err = c.get(ctx, u.String(), "application/octet-stream", token)
		if err != nil {
			return versionEvidence{}, err
		}
	}
	res, err = followConfigRedirects(ctx, res, u.String())
	if err != nil {
		return versionEvidence{}, err
	}
	b, err := registryBody(res, 1024*1024)
	if err != nil {
		return versionEvidence{}, err
	}
	if fmt.Sprintf("sha256:%x", sha256.Sum256(b)) != m.config {
		return versionEvidence{}, errors.New("image config digest mismatch")
	}
	var data struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant"`
		Config       struct {
			Labels map[string]string `json:"Labels"`
			Env    []string          `json:"Env"`
		} `json:"config"`
	}
	if json.Unmarshal(b, &data) != nil || data.OS != in.OS || data.Architecture != in.Architecture || (in.Variant != "" && data.Variant != in.Variant) {
		return versionEvidence{}, errors.New("image config platform mismatch")
	}
	evidence, err := resolveVersion(ref, data.Config.Labels, data.Config.Env)
	if err == nil {
		evidence.ImageID = m.config
	}
	return evidence, err
}

func registryVersionEvidence(ctx context.Context, c registryClient, ref imageRef, in registryInput, old, next string, out object) {
	out["version_change"] = "unknown"
	out["version_source"] = "digest_verified_registry_oci_config"
	a, err := c.configVersion(ctx, ref, in, old)
	if err != nil {
		out["version_reason"] = err.Error()
		return
	}
	out["core_recorded_version"] = a.Value
	out["core_recorded_version_field"] = a.Field
	b, err := c.configVersion(ctx, ref, in, next)
	if err != nil {
		out["version_reason"] = err.Error()
		return
	}
	out["registry_image_id"] = b.ImageID
	out["core_recorded_image_id"] = a.ImageID
	out["registry_version"] = b.Value
	out["registry_version_field"] = b.Field
	if a.Field != b.Field {
		out["version_reason"] = "version evidence fields differ"
		return
	}
	out["version_change"] = versionChange(a.Value, b.Value)
}

type versionEvidence struct {
	Value   string
	Field   string
	ImageID string
}

var linuxserverVersion = regexp.MustCompile(`^v?([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)-ls[0-9]+$`)
var plexVersion = regexp.MustCompile(`^v?([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)-[a-f0-9]{7,40}$`)

// Only well-defined publisher fields are considered. Never return raw labels
// or environment values. Suffix removal is publisher-specific, not generic.
func resolveVersion(ref imageRef, labels map[string]string, env []string) (versionEvidence, error) {
	ls := (ref.host == "lscr.io" || ref.host == "ghcr.io" || ref.host == "docker.io") && strings.HasPrefix(ref.path, "linuxserver/")
	plex := ref.host == "ghcr.io" && ref.path == "hotio/plex"
	ha := ref.host == "ghcr.io" && ref.path == "home-assistant/home-assistant"
	normalize := func(value string) string {
		if len(value) > 96 {
			return ""
		}
		if ls {
			if m := linuxserverVersion.FindStringSubmatch(value); m != nil {
				value = m[1]
			}
		}
		if plex {
			if m := plexVersion.FindStringSubmatch(value); m != nil {
				value = m[1]
			}
		}
		if _, ok := versionParts(value); ok {
			return value
		}
		return ""
	}
	keys := []string{"org.opencontainers.image.version"}
	if ls || plex {
		keys = append(keys, "build_version", "org.label-schema.version")
	}
	if ha {
		keys = append(keys, "io.hass.version")
	}
	for _, key := range keys {
		if value := normalize(labels[key]); value != "" {
			return versionEvidence{Value: value, Field: "label:" + key}, nil
		}
	}
	// Explicit application-specific variables only; generic VERSION may be
	// a dependency version or secret. Conflicting duplicate values fail closed.
	envKey := ""
	if plex {
		envKey = "PLEX_VERSION"
	} else if ls && ref.path == "linuxserver/emby" {
		envKey = "EMBY_VERSION"
	}
	if envKey != "" {
		found := ""
		for _, entry := range env {
			key, value, ok := strings.Cut(entry, "=")
			if !ok || key != envKey {
				continue
			}
			value = normalize(value)
			if value == "" || (found != "" && found != value) {
				return versionEvidence{}, errors.New("ambiguous application version metadata")
			}
			found = value
		}
		if found != "" {
			return versionEvidence{Value: found, Field: "env:" + envKey}, nil
		}
	}
	return versionEvidence{}, errors.New("supported publisher version metadata unavailable")
}
