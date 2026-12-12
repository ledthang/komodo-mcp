package server

import (
	"context"
	"errors"
	"github.com/ledthang/komodo-mcp/internal/core"
	"regexp"
)

var composeServiceName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")

func stackServiceParams(stack string, services []string) (object, error) {
	if !validTarget(stack) || len(services) > 20 {
		return nil, errors.New("invalid stack or too many services")
	}
	params := object{"stack": stack}
	if len(services) == 0 {
		return params, nil
	}
	seen := map[string]bool{}
	for _, service := range services {
		if !composeServiceName.MatchString(service) || seen[service] {
			return nil, errors.New("invalid or duplicate Compose service")
		}
		seen[service] = true
	}
	params["services"] = services
	return params, nil
}

// Core 2.3.4 ignores service filters for Swarm deploy. Fail closed on an
// absent or unknown mode rather than silently executing a whole stack.
func requireComposeStack(ctx context.Context, c core.Client, stack string) error {
	var row object
	if err := c.Call(ctx, "/read/GetStack", object{"stack": stack}, &row); err != nil {
		return err
	}
	cfg, ok := row["config"].(map[string]any)
	if !ok {
		return errors.New("stack configuration unavailable; selective operation refused")
	}
	swarm, ok := cfg["swarm_id"].(string)
	if !ok || swarm != "" {
		return errors.New("stack mode unknown or Swarm; selective operation refused")
	}
	return nil
}
