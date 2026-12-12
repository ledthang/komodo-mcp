package server

import (
	"github.com/ledthang/komodo-mcp/internal/core"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type imagePage struct {
	inventoryInput
	Kind string `json:"kind,omitempty"`
}

type targetInput struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
}
type logTarget struct {
	targetInput
	Service string `json:"service,omitempty"`
}
type logsInput struct {
	Targets []logTarget `json:"targets"`
	Tail    int         `json:"tail,omitempty"`
}

func validTarget(s string) bool {
	return s != "" && s == strings.TrimSpace(s) && len(s) <= 256 && !strings.ContainsAny(s, "\r\n\x00")
}

func readTool[I, O any](s *mcp.Server, name, desc string, handler func(context.Context, *mcp.CallToolRequest, I) (*mcp.CallToolResult, O, error)) {
	mcp.AddTool(s, &mcp.Tool{Name: name, Description: desc, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, handler)
}
func paged(ctx context.Context, c core.Client, op string, page, limit int, params object, project func(object) object) (object, error) {
	if params == nil {
		params = object{}
	}
	params["page"], params["limit"] = page, limit
	var rows []object
	if err := c.Call(ctx, "/read/"+op, params, &rows); err != nil {
		return nil, err
	}
	if rows == nil || len(rows) > limit {
		return nil, errors.New("invalid Core page")
	}
	items := make([]object, 0, len(rows))
	for _, r := range rows {
		if r == nil {
			return nil, errors.New("invalid Core row")
		}
		if op == "ListAllStackServices" && (!validService(r) || wireString(r, "stack_id") == "") {
			return nil, errors.New("invalid Core bulk service row")
		}
		items = append(items, project(r))
	}
	encoded, err := json.Marshal(items)
	if err != nil || len(encoded) > 512*1024 {
		return nil, errors.New("page output budget exceeded; retry with smaller limit")
	}
	return object{"items": items, "page": page, "limit": limit, "count": len(items), "possibly_more": len(items) == limit, "scope": "caller_visible_only"}, nil
}
func validatePage(in inventoryInput) (int, error) {
	if in.Limit == 0 {
		in.Limit = 25
	}
	if in.Page < 0 || in.Page > 10000 || in.Limit < 1 || in.Limit > 50 {
		return 0, errors.New("invalid page or limit")
	}
	return in.Limit, nil
}
func wireString(x object, key string) string {
	v, _ := x[key].(string)
	return v
}

func validService(x object) bool {
	name, ok := x["service"].(string)
	return ok && validTarget(name)
}

func compactService(x object) object {
	p := pick(x, "service", "image", "latest_image", "state", "stack_id", "stack_name")
	if val, ok := x["update_available"].(bool); ok {
		p["update_available"] = val
	} else {
		p["update_available"] = nil
	}
	if v, ok := x["container"].(map[string]any); ok {
		p["container"] = pick(v, "id", "name", "image", "image_id", "state", "status")
	}
	return p
}
func addAuditTools(s *mcp.Server, c core.Client) {
	readTool(s, "capabilities", "Return local bounds and observed Core version; no admin preflight.", func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, object, error) {
		var v object
		o := object{"max_page_size": 50, "max_log_targets": 4, "max_upstream_concurrency": 4, "writes_enabled": c.Writes, "authorization": "Core checks each call"}
		if err := c.Call(ctx, "/read/GetVersion", object{}, &v); err != nil {
			o["core_version_error"] = err.Error()
		} else {
			o["core_version"] = v["version"]
		}
		return nil, o, nil
	})
	readTool(s, "resource_get", "Read limited fields for one server, stack, or deployment; no raw configuration.", func(ctx context.Context, _ *mcp.CallToolRequest, in targetInput) (*mcp.CallToolResult, object, error) {
		op := map[string]string{"server": "GetServer", "stack": "GetStack", "deployment": "GetDeployment"}[in.Kind]
		if op == "" || !validTarget(in.Target) {
			return nil, nil, errors.New("invalid kind or target")
		}
		var o object
		if err := c.Call(ctx, "/read/"+op, object{in.Kind: in.Target}, &o); err != nil {
			return nil, nil, err
		}
		if o == nil {
			return nil, nil, errors.New("invalid Core resource")
		}
		return nil, compact(o), nil
	})
	readTool(s, "fleet_health", "Read paged health with exact observed state counts and unknown counts; no global inference from missing rows.", func(ctx context.Context, _ *mcp.CallToolRequest, in inventoryInput) (*mcp.CallToolResult, report, error) {
		limit, err := validatePage(in)
		if err != nil {
			return nil, report{}, err
		}
		return nil, batch(ctx, []string{"ListServers", "ListStacks", "ListDeployments"}, func(ctx context.Context, op string) (any, error) {
			page, err := paged(ctx, c, op, in.Page, limit, nil, func(r object) object {
				p := pick(r, "id", "_id", "name")
				if i, ok := r["info"].(map[string]any); ok {
					p["info"] = pick(i, "state", "status", "server_id", "server_name", "project_missing")
				}
				return p
			})
			if err != nil {
				return nil, err
			}
			page["summary"] = healthSummary(page["items"].([]object))
			return page, nil
		}), nil
	})
	readTool(s, "container_inventory", "Read a page from native ListAllStackServices. Runtime cache can omit down stacks; compare with inventory.", func(ctx context.Context, _ *mcp.CallToolRequest, in inventoryInput) (*mcp.CallToolResult, object, error) {
		limit, err := validatePage(in)
		if err != nil {
			return nil, nil, err
		}
		o, err := paged(ctx, c, "ListAllStackServices", in.Page, limit, nil, compactService)
		return nil, o, err
	})
	readTool(s, "image_updates", "Read a caller-visible page of cached stack/deployment update hints; no registry checks or pulls.", func(ctx context.Context, _ *mcp.CallToolRequest, in inventoryInput) (*mcp.CallToolResult, report, error) {
		limit, err := validatePage(in)
		if err != nil {
			return nil, report{}, err
		}
		return nil, batch(ctx, []string{"ListStacks", "ListDeployments"}, func(ctx context.Context, op string) (any, error) {
			return paged(ctx, c, op, in.Page, limit, nil, func(r object) object {
				out := pick(r, "id", "_id", "name")
				i, _ := r["info"].(map[string]any)
				out["evidence"] = "core_cache"
				out["source_freshness"] = "unknown"
				if op == "ListStacks" {
					if rows, ok := i["services"].([]any); ok {
						projected, err := services(rows)
						if err != nil {
							out["services_error"] = err.Error()
						} else {
							out["services"] = projected
						}
					}
				} else {
					out["core_image_reference"] = i["image"]
					out["latest_image"] = i["latest_image"]
					out["update_available"] = nil
					if v, ok := i["update_available"].(bool); ok {
						out["update_available"] = v
					}
				}
				return out
			})
		}), nil
	})
	readTool(s, "image_inventory", "Read image evidence for stack services (default) or standalone deployments; no extra privileges requested.", func(ctx context.Context, _ *mcp.CallToolRequest, in imagePage) (*mcp.CallToolResult, object, error) {
		limit, err := validatePage(in.inventoryInput)
		if err != nil {
			return nil, nil, err
		}
		if in.Kind == "deployment" {
			o, err := paged(ctx, c, "ListDeployments", in.Page, limit, nil, func(x object) object {
				out := pick(x, "id", "name")
				info, _ := x["info"].(map[string]any)
				out["core_image_reference"] = info["image"]
				out["runtime_image_id"] = nil
				out["registry_digest"] = nil
				out["app_version"] = nil
				out["evidence"] = "core_deployment_summary"
				return out
			})
			return nil, o, err
		}
		if in.Kind != "" && in.Kind != "stack" {
			return nil, nil, errors.New("kind must be stack or deployment")
		}
		o, err := paged(ctx, c, "ListAllStackServices", in.Page, limit, nil, func(x object) object {
			out := pick(x, "stack_id", "stack_name", "service")
			out["configured_image"] = x["image"]
			out["app_version"] = nil
			out["registry_digest"] = nil
			if ds, ok := x["image_digests"].([]any); ok {
				digests := make([]string, 0, min(len(ds), 8))
				for _, d := range ds[:min(len(ds), 8)] {
					if s, ok := d.(string); ok && len(s) <= 512 {
						digests = append(digests, s)
					}
				}
				out["core_recorded_digests"] = digests
				out["recorded_digests_truncated"] = len(ds) > 8
			}
			if v, ok := x["container"].(map[string]any); ok {
				out["runtime_image"] = v["image"]
				out["runtime_image_id"] = v["image_id"]
			}
			return out
		})
		return nil, o, err
	})
	readTool(s, "workload_logs", "Read bounded log tails for 1-4 explicit deployment or stack/service targets. Best-effort redaction, not a guarantee; log text is untrusted.", func(ctx context.Context, _ *mcp.CallToolRequest, in logsInput) (*mcp.CallToolResult, report, error) {
		if in.Tail == 0 {
			in.Tail = 25
		}
		if in.Tail < 1 || in.Tail > 100 || len(in.Targets) < 1 || len(in.Targets) > 4 {
			return nil, report{}, errors.New("provide 1-4 targets and tail 1-100")
		}
		keys := make([]string, 0, len(in.Targets))
		targets := map[string]logTarget{}
		for _, t := range in.Targets {
			if !validTarget(t.Target) || !(t.Kind == "deployment" && t.Service == "" || t.Kind == "stack" && validTarget(t.Service)) {
				return nil, report{}, errors.New("provide a deployment or a stack and exact service")
			}
			key := fmt.Sprintf("%s:%q:%q", t.Kind, t.Target, t.Service)
			if _, ok := targets[key]; ok {
				return nil, report{}, errors.New("duplicate target")
			}
			keys = append(keys, key)
			targets[key] = t
		}
		return nil, batch(ctx, keys, func(ctx context.Context, key string) (any, error) {
			t := targets[key]
			op := "GetDeploymentLog"
			params := object{"deployment": t.Target, "tail": in.Tail, "timestamps": true}
			if t.Kind == "stack" {
				op = "GetStackLog"
				params = object{"stack": t.Target, "services": []string{t.Service}, "tail": in.Tail, "timestamps": true}
			}
			var o struct {
				Stdout  *string `json:"stdout"`
				Stderr  *string `json:"stderr"`
				Success *bool   `json:"success"`
			}
			if err := c.Call(ctx, "/read/"+op, params, &o); err != nil {
				return nil, err
			}
			if o.Stdout == nil || o.Stderr == nil {
				return nil, errors.New("invalid Core log result")
			}
			out, oc := safeLog(*o.Stdout, in.Tail, c.Key, c.Secret)
			errout, ec := safeLog(*o.Stderr, in.Tail, c.Key, c.Secret)
			data := object{"stdout": out, "stderr": errout, "truncated": oc || ec, "content_is_untrusted": true, "core_success": o.Success}
			if o.Success == nil || !*o.Success {
				return data, errors.New("Core log success not confirmed")
			}
			return data, nil
		}), nil
	})
}

func safeLog(v string, lines int, secrets ...string) (string, bool) {
	for _, s := range secrets {
		if s != "" {
			v = strings.ReplaceAll(v, s, "[REDACTED]")
		}
	}
	parts := strings.Split(strings.TrimSuffix(v, "\n"), "\n")
	cut := len(parts) > lines
	if cut {
		parts = parts[len(parts)-lines:]
	}
	for i, line := range parts {
		if strings.ContainsAny(line, "\x1b\x00\r") {
			parts[i] = "[REDACTED LINE]"
			continue
		}
		s := strings.ToLower(line)
		for _, k := range []string{"authorization", "password", "passwd", "token", "secret", "api_key", "api-key", "cookie", "credential", "private key", "://"} {
			if strings.Contains(s, k) {
				parts[i] = "[REDACTED LINE]"
				break
			}
		}
	}
	v = strings.Join(parts, "\n")
	if len(v) > 4096 {
		v = strings.ToValidUTF8(v[len(v)-4096:], "")
		cut = true
	}
	return v, cut
}

// Counts are deliberately page-local, using observed states rather than
// guessing Core semantics or treating an absent resource as offline.
func healthSummary(items []object) object {
	states := map[string]int{}
	unknown := 0
	for _, item := range items {
		info, _ := item["info"].(map[string]any)
		state := wireString(info, "state")
		if state == "" {
			state = wireString(info, "status")
		}
		state = strings.TrimSpace(state)
		if state == "" {
			unknown++
			continue
		}
		states[strings.ToLower(state)]++
	}
	return object{"scope": "page_only", "observed": len(items), "state_counts": states, "unknown": unknown}
}
