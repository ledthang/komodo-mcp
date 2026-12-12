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
)

func registryRealmAllowed(host, realm string) bool {
	return host == realm ||
		((host == "registry-1.docker.io" || host == "docker.n8n.io") && realm == "auth.docker.io") ||
		(host == "lscr.io" && realm == "ghcr.io")
}

var stableVersion = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

func versionParts(s string) ([3]uint64, bool) {
	var out [3]uint64
	m := stableVersion.FindStringSubmatch(s)
	if m == nil {
		return out, false
	}
	for i := range out {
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
	for i, kind := range []string{"major", "minor", "patch"} {
		if b[i] < a[i] {
			return "downgrade"
		}
		if b[i] > a[i] {
			return kind
		}
	}
	return "same_version"
}

func (c registryClient) configVersion(ctx context.Context, ref imageRef, in registryInput, digest string) (string, error) {
	ref.selector = digest
	m, err := c.fetch(ctx, ref)
	if err != nil {
		return "", err
	}
	if !manifestMedia(m.mediaType) || !sha256Digest.MatchString(m.config) {
		return "", errors.New("image config digest unavailable")
	}
	host := ref.host
	if host == "docker.io" {
		host = "registry-1.docker.io"
	}
	u := url.URL{Scheme: "https", Host: host, Path: "/v2/" + ref.path + "/blobs/" + m.config}
	res, err := c.get(ctx, u.String(), "application/octet-stream", "")
	if err != nil {
		return "", err
	}
	if res.StatusCode == http.StatusUnauthorized {
		challenge := res.Header.Get("WWW-Authenticate")
		res.Body.Close()
		token, err := c.token(ctx, challenge, host, ref.path)
		if err != nil {
			return "", err
		}
		res, err = c.get(ctx, u.String(), "application/octet-stream", token)
		if err != nil {
			return "", err
		}
	}
	res, err = followConfigRedirects(ctx, res, u.String())
	if err != nil {
		return "", err
	}
	b, err := registryBody(res, 1024*1024)
	if err != nil {
		return "", err
	}
	if fmt.Sprintf("sha256:%x", sha256.Sum256(b)) != m.config {
		return "", errors.New("image config digest mismatch")
	}
	var data struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant"`
		Config       struct {
			Labels map[string]string `json:"Labels"`
		} `json:"config"`
	}
	if json.Unmarshal(b, &data) != nil || data.OS != in.OS || data.Architecture != in.Architecture || (in.Variant != "" && data.Variant != in.Variant) {
		return "", errors.New("image config platform mismatch")
	}
	v := data.Config.Labels["org.opencontainers.image.version"]
	if _, ok := versionParts(v); !ok {
		return "", errors.New("stable OCI version unavailable")
	}
	return v, nil
}

func registryVersionEvidence(ctx context.Context, c registryClient, ref imageRef, in registryInput, old, next string, out object) {
	out["version_change"] = "unknown"
	out["version_source"] = "digest_verified_registry_oci_config"
	a, err := c.configVersion(ctx, ref, in, old)
	if err != nil {
		out["version_reason"] = err.Error()
		return
	}
	out["core_recorded_version"] = a
	b, err := c.configVersion(ctx, ref, in, next)
	if err != nil {
		out["version_reason"] = err.Error()
		return
	}
	out["registry_version"] = b
	out["version_change"] = versionChange(a, b)
}
