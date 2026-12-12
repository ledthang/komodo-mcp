package server

import (
	"context"
	"errors"
	"fmt"
	"github.com/ledthang/komodo-mcp/internal/core"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type exactTarget struct {
	Target string `json:"target"`
}
type stackPullInput struct {
	Target   string   `json:"target"`
	Services []string `json:"services,omitempty"`
}
type lifecycleInput struct {
	Target string `json:"target"`
	Action string `json:"action"`
}
type catalogInput struct {
	inventoryInput
	Kind string `json:"kind"`
}
type safeConfig struct {
	SendAlerts     *bool `json:"send_alerts,omitempty"`
	PollForUpdates *bool `json:"poll_for_updates,omitempty"`
}
type safeConfigInput struct {
	Kind   string     `json:"kind,omitempty"`
	ID     string     `json:"id"`
	Config safeConfig `json:"config"`
}
type createInput struct {
	Kind   string     `json:"kind,omitempty"`
	Name   string     `json:"name"`
	Config safeConfig `json:"config"`
}
type jobInput struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
}

func wireID(o object) string {
	for _, k := range []string{"id", "_id"} {
		if s, ok := o[k].(string); ok && s != "" {
			return s
		}
		if x, ok := o[k].(map[string]any); ok {
			if s, ok := x["$oid"].(string); ok {
				return s
			}
		}
	}
	return ""
}
func updateProjection(o object) object {
	p := pick(o, "operation", "status", "start_ts", "end_ts")
	p["id"] = wireID(o)
	p["success"] = nil
	if state, ok := o["status"].(string); ok && strings.EqualFold(state, "complete") {
		p["success"] = o["success"]
	}
	return p
}
func executeSingle(ctx context.Context, c core.Client, op string, params object) (object, error) {
	var o object
	if err := c.Call(ctx, "/execute/"+op, params, &o); err != nil {
		return nil, fmt.Errorf("submission not confirmed: %w; check Core before retrying", err)
	}
	if wireID(o) == "" {
		return nil, errors.New("submission not confirmed: Core omitted update ID; check Core before retrying")
	}
	return object{"status": "submitted", "update": updateProjection(o)}, nil
}
func mutateTool[I any](s *mcp.Server, name, desc string, h func(context.Context, *mcp.CallToolRequest, I) (*mcp.CallToolResult, object, error)) {
	mcp.AddTool(s, &mcp.Tool{Name: name, Description: desc, Annotations: &mcp.ToolAnnotations{DestructiveHint: boolPtr(true)}}, h)
}
func inspectView(o object) object {
	p := pick(o, "Id", "Name", "Image", "Created", "RestartCount", "Platform")
	if state, ok := o["State"].(map[string]any); ok {
		p["state"] = pick(state, "Status", "Running", "Restarting", "OOMKilled", "ExitCode", "StartedAt", "FinishedAt")
		if health, ok := state["Health"].(map[string]any); ok {
			p["health"] = pick(health, "Status", "FailingStreak")
		}
	}
	p["oci_version"] = nil
	p["oci_revision"] = nil
	if cfg, ok := o["Config"].(map[string]any); ok {
		if x, ok := cfg["Image"].(string); ok {
			p["image_reference"] = x
		}
		if labels, ok := cfg["Labels"].(map[string]any); ok {
			for k, v := range map[string]string{"org.opencontainers.image.version": "oci_version", "org.opencontainers.image.revision": "oci_revision"} {
				if str, ok := labels[k].(string); ok && len(str) <= 256 && !strings.ContainsAny(str, "\r\n") {
					p[v] = str
				}
			}
		}
	}
	return p
}
func addExtraTools(s *mcp.Server, c core.Client) {
	readTool(s, "container_inspect", "Inspect one deployment or exact stack service; allowlisted fields only.", func(ctx context.Context, _ *mcp.CallToolRequest, in logTarget) (*mcp.CallToolResult, object, error) {
		o, err := inspectOne(ctx, c, in)
		return nil, o, err
	})
	readTool(s, "maintenance_verify", "Read-only verification of an exact container against the approved image config ID and Docker health; no network probes or mutations.", func(ctx context.Context, _ *mcp.CallToolRequest, in maintenanceInput) (*mcp.CallToolResult, object, error) {
		o, err := verifyMaintenance(ctx, c, in)
		return nil, o, err
	})
	readTool(s, "server_metrics", "Read cached metrics for one server.", func(ctx context.Context, _ *mcp.CallToolRequest, in exactTarget) (*mcp.CallToolResult, object, error) {
		o, err := metricsOne(ctx, c, in)
		return nil, o, err
	})
	readTool(s, "container_inspect_batch", "Inspect 1-12 exact targets; independent Core Inspect permissions; partial results.", func(ctx context.Context, _ *mcp.CallToolRequest, in inspectBatchInput) (*mcp.CallToolResult, report, error) {
		keys, targets, err := indexInspectTargets(in.Targets)
		if err != nil {
			return nil, report{}, err
		}
		return nil, batch(ctx, keys, func(ctx context.Context, key string) (any, error) {
			return inspectOne(ctx, c, targets[key])
		}), nil
	})
	readTool(s, "server_metrics_batch", "Read cached metrics for 1-12 named servers; independent Core Read permissions.", func(ctx context.Context, _ *mcp.CallToolRequest, in metricsBatchInput) (*mcp.CallToolResult, report, error) {
		if len(in.Servers) < 1 || len(in.Servers) > 12 {
			return nil, report{}, errors.New("provide 1-12 servers")
		}
		seen := map[string]bool{}
		for _, target := range in.Servers {
			if !validTarget(target) || seen[target] {
				return nil, report{}, errors.New("invalid or duplicate server")
			}
			seen[target] = true
		}
		return nil, batch(ctx, in.Servers, func(ctx context.Context, target string) (any, error) {
			return metricsOne(ctx, c, exactTarget{Target: target})
		}), nil
	})
	readTool(s, "update_status", "Read one Core update by ID without logs or configuration.", func(ctx context.Context, _ *mcp.CallToolRequest, in exactTarget) (*mcp.CallToolResult, object, error) {
		if !validTarget(in.Target) {
			return nil, nil, errors.New("invalid update id")
		}
		var o object
		if err := c.Call(ctx, "/read/GetUpdate", object{"id": in.Target}, &o); err != nil {
			return nil, nil, err
		}
		if o["status"] == nil {
			return nil, nil, errors.New("invalid update status")
		}
		return nil, updateProjection(o), nil
	})
	readTool(s, "resource_catalog", "List caller-visible builds, repos, procedures, actions, or schedules. Never returns source or config.", func(ctx context.Context, _ *mcp.CallToolRequest, in catalogInput) (*mcp.CallToolResult, object, error) {
		op := map[string]string{"build": "ListBuilds", "repo": "ListRepos", "procedure": "ListProcedures", "action": "ListActions", "schedule": "ListSchedules"}[in.Kind]
		if op == "" {
			return nil, nil, errors.New("invalid kind")
		}
		limit, err := validatePage(in.inventoryInput)
		if err != nil {
			return nil, nil, err
		}
		o, err := paged(ctx, c, op, in.Page, limit, nil, func(o object) object { return pick(o, "id", "_id", "name", "type", "template") })
		return nil, o, err
	})
	readTool(s, "resource_config_get", "Read allowlisted alert and image-polling settings for one stack or deployment.", func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
		exactTarget
		Kind string `json:"kind,omitempty"`
	}) (*mcp.CallToolResult, object, error) {
		kind, suffix := configKind(in.Kind)
		if suffix == "" || !validTarget(in.Target) {
			return nil, nil, errors.New("invalid kind or target")
		}
		var o object
		if err := c.Call(ctx, "/read/Get"+suffix, object{kind: in.Target}, &o); err != nil {
			return nil, nil, err
		}
		cfg, ok := o["config"].(map[string]any)
		if !ok || wireID(o) == "" {
			return nil, nil, errors.New("Core omitted requested config")
		}
		return nil, object{"id": wireID(o), "name": o["name"], "kind": kind, "config": pick(cfg, "send_alerts", "poll_for_updates")}, nil
	})

	if !c.Writes {
		return
	}
	mutateTool(s, "deployment_action", "Submit one deployment start, stop, restart, or deploy. Check update_status for completion.", func(ctx context.Context, _ *mcp.CallToolRequest, in lifecycleInput) (*mcp.CallToolResult, object, error) {
		op := map[string]string{"start": "StartDeployment", "stop": "StopDeployment", "restart": "RestartDeployment", "deploy": "Deploy"}[in.Action]
		if op == "" || !validTarget(in.Target) {
			return nil, nil, errors.New("invalid action or deployment")
		}
		o, err := executeSingle(ctx, c, op, object{"deployment": in.Target})
		return nil, o, err
	})
	mutateTool(s, "stack_pull", "Explicitly pull images for one stack, optionally exact Compose services. Never used by inventory or image updates.", func(ctx context.Context, _ *mcp.CallToolRequest, in stackPullInput) (*mcp.CallToolResult, object, error) {
		params, err := stackServiceParams(in.Target, in.Services)
		if err != nil {
			return nil, nil, err
		}
		if len(in.Services) > 0 {
			if err := requireComposeStack(ctx, c, in.Target); err != nil {
				return nil, nil, err
			}
		}
		o, err := executeSingle(ctx, c, "PullStack", params)
		return nil, o, err
	})
	mutateTool(s, "job_action", "Run one existing Core build or pull one existing repo. Core authorizes; this does not accept scripts or arbitrary parameters.", func(ctx context.Context, _ *mcp.CallToolRequest, in jobInput) (*mcp.CallToolResult, object, error) {
		op := map[string]string{"build": "RunBuild", "repo": "PullRepo"}[in.Kind]
		if op == "" || !validTarget(in.Target) {
			return nil, nil, errors.New("invalid kind or target")
		}
		o, err := executeSingle(ctx, c, op, object{in.Kind: in.Target})
		return nil, o, err
	})
	mutateTool(s, "resource_config_update", "Patch one stack or deployment by ID: only send_alerts and poll_for_updates. No redeploy.", func(ctx context.Context, _ *mcp.CallToolRequest, in safeConfigInput) (*mcp.CallToolResult, object, error) {
		_, suffix := configKind(in.Kind)
		if suffix == "" || !validTarget(in.ID) || (in.Config.SendAlerts == nil && in.Config.PollForUpdates == nil) {
			return nil, nil, errors.New("provide a supported kind, ID and at least one setting")
		}
		o, err := writeResource(ctx, c, "Update"+suffix, object{"id": in.ID, "config": in.Config})
		return nil, o, err
	})
	mutateTool(s, "resource_create", "Create an unassigned stack or deployment record without a host, image, compose contents or deploy.", func(ctx context.Context, _ *mcp.CallToolRequest, in createInput) (*mcp.CallToolResult, object, error) {
		_, suffix := configKind(in.Kind)
		if suffix == "" || !validTarget(in.Name) {
			return nil, nil, errors.New("invalid kind or resource name")
		}
		o, err := writeResource(ctx, c, "Create"+suffix, object{"name": in.Name, "config": in.Config})
		return nil, o, err
	})
}
func configKind(kind string) (string, string) {
	if kind == "" || kind == "deployment" {
		return "deployment", "Deployment"
	}
	if kind == "stack" {
		return "stack", "Stack"
	}
	return "", ""
}

func writeResource(ctx context.Context, c core.Client, op string, params object) (object, error) {
	var o object
	if err := c.Call(ctx, "/write/"+op, params, &o); err != nil {
		return nil, fmt.Errorf("write not confirmed: %w; check Core before retrying", err)
	}
	if wireID(o) == "" {
		return nil, errors.New("write not confirmed: Core omitted resource ID")
	}
	return object{"status": "accepted", "id": wireID(o), "name": o["name"]}, nil
}

type inspectBatchInput struct {
	Targets []logTarget `json:"targets"`
}
type metricsBatchInput struct {
	Servers []string `json:"servers"`
}

func indexInspectTargets(in []logTarget) ([]string, map[string]logTarget, error) {
	if len(in) < 1 || len(in) > 12 {
		return nil, nil, errors.New("provide 1-12 targets")
	}
	keys := make([]string, 0, len(in))
	targets := map[string]logTarget{}
	for _, t := range in {
		if !validTarget(t.Target) || !(t.Kind == "deployment" && t.Service == "" || t.Kind == "stack" && validTarget(t.Service)) {
			return nil, nil, errors.New("invalid inspect target")
		}
		key := fmt.Sprintf("%s:%q:%q", t.Kind, t.Target, t.Service)
		if _, ok := targets[key]; ok {
			return nil, nil, errors.New("duplicate inspect target")
		}
		keys = append(keys, key)
		targets[key] = t
	}
	return keys, targets, nil
}

func inspectOne(ctx context.Context, c core.Client, in logTarget) (object, error) {
	if !validTarget(in.Target) {
		return nil, errors.New("invalid target")
	}
	var op string
	var params object
	switch {
	case in.Kind == "stack" && validTarget(in.Service):
		op = "InspectStackContainer"
		params = object{"stack": in.Target, "service": in.Service}
	case in.Kind == "deployment" && in.Service == "":
		op = "InspectDeploymentContainer"
		params = object{"deployment": in.Target}
	default:
		return nil, errors.New("provide a deployment or stack with service")
	}
	var o object
	if err := c.Call(ctx, "/read/"+op, params, &o); err != nil {
		return nil, err
	}
	if id, _ := o["Id"].(string); id == "" {
		return nil, errors.New("Core did not return a container ID")
	}
	return inspectView(o), nil
}

func metricsOne(ctx context.Context, c core.Client, in exactTarget) (object, error) {
	if !validTarget(in.Target) {
		return nil, errors.New("invalid server")
	}
	var o object
	if err := c.Call(ctx, "/read/GetSystemStats", object{"server": in.Target}, &o); err != nil {
		return nil, err
	}
	if o == nil {
		return nil, errors.New("no Core stats")
	}
	p := pick(o, "cpu_perc", "mem_used_gb", "mem_total_gb", "swap_total_gb", "swap_used_gb", "refresh_ts", "refresh_list_ts", "polling_rate")
	if rows, ok := o["disks"].([]any); ok {
		disks := make([]object, 0, min(32, len(rows)))
		for _, r := range rows[:min(32, len(rows))] {
			if d, ok := r.(map[string]any); ok {
				disks = append(disks, pick(d, "mount", "file_system", "used_gb", "total_gb"))
			}
		}
		p["disks"] = disks
		p["disks_truncated"] = len(rows) > 32
	}
	return p, nil
}
