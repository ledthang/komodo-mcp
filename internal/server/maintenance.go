package server

import (
	"github.com/ledthang/komodo-mcp/internal/core"
	"context"
	"errors"
	"github.com/ledthang/komodo-mcp/internal/registry"
)

type maintenanceInput struct {
	Kind            string `json:"kind"`
	Target          string `json:"target"`
	Service         string `json:"service,omitempty"`
	ExpectedImageID string `json:"expected_image_id"`
}

func verifyMaintenance(ctx context.Context, c core.Client, in maintenanceInput) (object, error) {
	if !registry.IsDigest(in.ExpectedImageID) {
		return nil, errors.New("expected image config ID must be sha256 digest, not manifest digest")
	}
	o, err := inspectOne(ctx, c, logTarget{targetInput: targetInput{Kind: in.Kind, Target: in.Target}, Service: in.Service})
	if err != nil {
		return nil, err
	}
	return maintenanceEvidence(o, in.ExpectedImageID), nil
}

func maintenanceEvidence(o object, expected string) object {
	out := object{"status": "unknown", "expected_image_id": expected, "observed_image_id": o["Image"], "container_id": o["Id"], "application_ready": nil}
	image, _ := o["Image"].(string)
	if !registry.IsDigest(image) {
		return out
	}
	if image != expected {
		out["status"] = "image_mismatch"
		return out
	}
	state, _ := o["state"].(map[string]any)
	running, known := state["Running"].(bool)
	oom, oomKnown := state["OOMKilled"].(bool)
	if !known || !oomKnown {
		return out
	}
	if !running || oom {
		out["status"] = "runtime_failed"
		return out
	}
	health, _ := o["health"].(map[string]any)
	out["docker_health"] = health["Status"]
	switch health["Status"] {
	case "healthy":
		out["status"] = "docker_verified"
	case "unhealthy":
		out["status"] = "runtime_failed"
	case "starting":
		out["status"] = "starting"
	default:
		out["status"] = "running_health_unknown"
	}
	return out
}
