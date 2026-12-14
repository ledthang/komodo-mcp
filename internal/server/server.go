package server

import (
	"context"
	"errors"
	"github.com/ledthang/komodo-mcp/internal/core"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type inventoryInput struct {
	Page  int `json:"page,omitempty"`
	Limit int `json:"limit,omitempty"`
}
type servicesInput struct {
	Stacks []string `json:"stacks"`
}
type actionInput struct {
	Stack    string   `json:"stack"`
	Action   string   `json:"action"`
	Services []string `json:"services,omitempty"`
}

var Version = "0.6.6-dev"

func server(c core.Client) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "komodo-mcp", Version: Version}, nil)
	readTool(s, "inventory", "Read independent caller-visible server, stack and deployment pages. Zero-based page; limit 1-50; default 25.", func(ctx context.Context, _ *mcp.CallToolRequest, in inventoryInput) (*mcp.CallToolResult, report, error) {
		limit, err := validatePage(in)
		if err != nil {
			return nil, report{}, err
		}
		return nil, batch(ctx, []string{"ListServers", "ListStacks", "ListDeployments"}, func(ctx context.Context, t string) (any, error) {
			return paged(ctx, c, t, in.Page, limit, nil, compact)
		}), nil
	})
	readTool(s, "stack_services", "Read services for 1-20 named stacks, independently. Missing update flags are unknown.", func(ctx context.Context, _ *mcp.CallToolRequest, in servicesInput) (*mcp.CallToolResult, report, error) {
		if len(in.Stacks) < 1 || len(in.Stacks) > 20 {
			return nil, report{}, errors.New("provide 1-20 stacks")
		}
		seen := map[string]bool{}
		for _, t := range in.Stacks {
			if !validTarget(t) || seen[t] {
				return nil, report{}, errors.New("invalid or duplicate stack")
			}
			seen[t] = true
		}
		return nil, batch(ctx, in.Stacks, func(ctx context.Context, t string) (any, error) {
			var rows []any
			if err := c.Call(ctx, "/read/ListStackServices", object{"stack": t}, &rows); err != nil {
				return nil, err
			}
			if rows == nil {
				return nil, errors.New("invalid Core services")
			}
			if len(rows) > 50 {
				return nil, errors.New("too many services; use paged container_inventory")
			}
			return services(rows)
		}), nil
	})
	addAuditTools(s, c)
	addExtraTools(s, c)
	addRegistryTool(s, c)
	if c.Writes {
		mcp.AddTool(s, &mcp.Tool{Name: "stack_action", Description: "Execute one explicit stack start, stop, restart or deploy; optional exact Compose services. May interrupt service; Core enforces Execute. Returns submission status, not verified completion.", Annotations: &mcp.ToolAnnotations{DestructiveHint: boolPtr(true)}}, func(ctx context.Context, _ *mcp.CallToolRequest, in actionInput) (*mcp.CallToolResult, object, error) {
			actions := map[string]string{"start": "StartStack", "stop": "StopStack", "restart": "RestartStack", "deploy": "DeployStack"}
			op, ok := actions[in.Action]
			if !ok || !validTarget(in.Stack) {
				return nil, nil, errors.New("invalid action or stack")
			}
			params, err := stackServiceParams(in.Stack, in.Services)
			if err != nil {
				return nil, nil, err
			}
			if len(in.Services) > 0 {
				if err := requireComposeStack(ctx, c, in.Stack); err != nil {
					return nil, nil, err
				}
			}
			out, err := executeSingle(ctx, c, op, params)
			return nil, out, err
		})
	}
	return s
}
func boolPtr(v bool) *bool { return &v }
