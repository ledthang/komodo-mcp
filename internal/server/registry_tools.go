package server

import (
	"context"
	"errors"
	"fmt"
	"github.com/ledthang/komodo-mcp/internal/core"
	"github.com/ledthang/komodo-mcp/internal/registry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type registryInput struct {
	Stack        string `json:"stack"`
	Service      string `json:"service"`
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
}

func addRegistryTool(s *mcp.Server, c core.Client) {
	probe, err := registry.New()
	if err != nil || !probe.Enabled() {
		return
	}
	readTool(s, "image_registry_check", "Check one exact readable stack service against an allowlisted registry. HTTPS metadata only; optional operator-configured host-bound registry credentials, no pull or Core key to registry. Platform is explicit.", func(ctx context.Context, _ *mcp.CallToolRequest, in registryInput) (*mcp.CallToolResult, object, error) {
		o, err := registryCheckOne(ctx, c, probe, in)
		return nil, o, err
	})
	readTool(s, "image_registry_check_batch", "Check 1-16 exact readable stack services against allowlisted registries; independent results; no pulls.", func(ctx context.Context, _ *mcp.CallToolRequest, in registryBatchInput) (*mcp.CallToolResult, report, error) {
		if len(in.Targets) < 1 || len(in.Targets) > 16 {
			return nil, report{}, errors.New("provide 1-16 registry targets")
		}
		keys := make([]string, 0, len(in.Targets))
		targets := map[string]registryInput{}
		for _, t := range in.Targets {
			if !validTarget(t.Stack) || !validTarget(t.Service) || !registry.ValidPlatformPart(t.OS) || !registry.ValidPlatformPart(t.Architecture) || (t.Variant != "" && !registry.ValidPlatformPart(t.Variant)) {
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
			return registryCheckOne(ctx, c, probe, targets[key])
		}), nil
	})
}

type registryBatchInput struct {
	Targets []registryInput `json:"targets"`
}

type registryProbe interface {
	Check(context.Context, map[string]any, registry.Platform) (map[string]any, error)
}

func registryCheckOne(ctx context.Context, c core.Client, probe registryProbe, in registryInput) (object, error) {
	if !validTarget(in.Stack) || !validTarget(in.Service) || !registry.ValidPlatformPart(in.OS) || !registry.ValidPlatformPart(in.Architecture) || (in.Variant != "" && !registry.ValidPlatformPart(in.Variant)) {
		return nil, errors.New("provide an exact stack/service and valid os/architecture")
	}
	var rows []object
	if err := c.Call(ctx, "/read/ListStackServices", object{"stack": in.Stack}, &rows); err != nil {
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
	return probe.Check(ctx, row, registry.Platform{OS: in.OS, Architecture: in.Architecture, Variant: in.Variant})
}
