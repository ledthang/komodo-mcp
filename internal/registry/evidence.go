package registry

import (
	"context"
	"errors"
	"time"
)

func recordedDigest(row map[string]any, want imageRef) (string, error) {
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

// Check compares metadata for a service already authorized by Core.
func (c Client) Check(ctx context.Context, row map[string]any, platformInput Platform) (map[string]any, error) {
	raw, _ := row["image"].(string)
	ref, err := parseImage(raw)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"observed_at": time.Now().UTC(), "source": "anonymous_registry", "image": raw, "status": "unknown", "registry_digest": nil, "platform_digest": nil, "core_recorded_digest": nil}
	if c.authFor(ref.host) {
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
	if ctx.Err() != nil {
		out["reason"] = "registry batch canceled before probe"
		return out, nil
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < time.Second {
		out["reason"] = "insufficient registry batch deadline"
		return out, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 16*time.Second)
	defer cancel()
	current, err := c.fetch(ctx, ref)
	if err != nil {
		out["reason"] = err.Error()
		return out, nil
	}
	out["registry_digest"] = current.digest
	out["registry_media_type"] = current.mediaType
	platform, pErr := current.platform(platformInput)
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
	old, err := c.fetch(ctx, ref)
	if err != nil {
		out["reason"] = "Core-recorded manifest not comparable: " + err.Error()
		return out, nil
	}
	oldPlatform, err := old.platform(platformInput)
	if err != nil {
		out["reason"] = err.Error()
		return out, nil
	}
	out["core_recorded_platform_digest"] = oldPlatform
	out["status"] = "different_content"
	if oldPlatform == platform {
		out["status"] = "same_content"
	} else {
		registryVersionEvidence(ctx, c, ref, platformInput, oldPlatform, platform, out)
	}
	return out, nil
}

var registrySlots = make(chan struct{}, 2)
