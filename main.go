package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type core struct {
	address, key, secret string
	writes               bool
	meter                *rpcMeter
	registryAuth         registryCredentials
}

var slots = make(chan struct{}, 4)
var client = &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type rpcMeter struct {
	calls         atomic.Int64
	responseBytes atomic.Int64
}

func (c core) call(ctx context.Context, route string, params any, out any) error {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	parts := strings.Split(strings.TrimPrefix(route, "/"), "/")
	if len(parts) != 2 {
		return errors.New("invalid RPC route")
	}
	b, err := json.Marshal(object{"type": parts[1], "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.address+"/"+parts[0], bytes.NewReader(b))
	if err != nil {
		return errors.New("request construction failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Api-Key", c.key)
	req.Header.Set("X-Api-Secret", c.secret)
	meter := c.meter
	if meter != nil {
		meter.calls.Add(1)
	}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("Core connection failed or timed out")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		switch res.StatusCode {
		case 401:
			return errors.New("Core authentication failed")
		case 403:
			return errors.New("Core access denied")
		case 429:
			return errors.New("Core rate limited")
		default:
			return fmt.Errorf("Core HTTP %d", res.StatusCode)
		}
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 2*1024*1024+1))
	if err != nil {
		return errors.New("Core response read failed")
	}
	if meter != nil {
		meter.responseBytes.Add(int64(len(data)))
	}
	if len(data) > 2*1024*1024 {
		return errors.New("Core response exceeds 2 MiB")
	}
	if json.Unmarshal(data, out) != nil {
		return errors.New("unexpected Core response")
	}
	return nil
}

type result struct {
	Target string `json:"target"`
	Data   any    `json:"data,omitempty"`
	Error  string `json:"error,omitempty"`
}
type report struct {
	Complete   bool      `json:"complete"`
	ObservedAt time.Time `json:"observed_at"`
	Results    []result  `json:"results"`
}
type object = map[string]any

func pick(in object, keys ...string) object {
	out := object{}
	for _, k := range keys {
		if v, ok := in[k]; ok {
			out[k] = v
		}
	}
	return out
}
func services(v any) ([]object, error) {
	out := []object{}
	rows, ok := v.([]any)
	if !ok || rows == nil {
		return nil, errors.New("invalid Core services")
	}
	for _, row := range rows {
		if x, ok := row.(map[string]any); ok && validService(x) {
			p := compactService(x)
			p["update_available"] = nil
			if b, ok := x["update_available"].(bool); ok {
				p["update_available"] = b
			}
			out = append(out, p)
		} else {
			return nil, errors.New("invalid Core service row")
		}
	}
	return out, nil
}
func compact(x object) object {
	p := pick(x, "name", "id", "_id", "tags")
	if info, ok := x["info"].(map[string]any); ok {
		q := pick(info, "state", "status", "server_id", "server_name", "image", "latest_image", "version", "region", "update_available", "project_missing")
		if v, ok := info["services"]; ok {
			rows, err := services(v)
			if err != nil {
				q["services_error"] = err.Error()
			} else {
				q["services"] = rows
			}
		}
		p["info"] = q
	}
	return p
}
func batch(ctx context.Context, targets []string, f func(context.Context, string) (any, error)) report {
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	r := report{Complete: true, ObservedAt: time.Now().UTC(), Results: make([]result, len(targets))}
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t string) {
			defer wg.Done()
			v, e := f(ctx, t)
			r.Results[i] = result{Target: t, Data: v}
			if e != nil {
				r.Results[i].Error = e.Error()
			}
		}(i, t)
	}
	wg.Wait()
	remaining := 512 * 1024
	for i := range r.Results {
		x := &r.Results[i]
		if x.Data != nil {
			encoded, err := json.Marshal(x.Data)
			if err != nil || len(encoded) > remaining {
				x.Data = nil
				x.Error = "batch output budget exceeded; retry with fewer targets"
			} else {
				remaining -= len(encoded)
			}
		}
	}
	for _, x := range r.Results {
		if x.Error != "" {
			r.Complete = false
		}
	}
	return r
}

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

var buildVersion = "0.4.1-dev"

func server(c core) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "komodo-mcp", Version: buildVersion}, nil)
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
			if err := c.call(ctx, "/read/ListStackServices", object{"stack": t}, &rows); err != nil {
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
	if c.writes {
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

// The SDK sets no-cache for streaming; these per-caller responses must not
// be stored either, including by a shared cache in front of the adapter.
type noStoreWriter struct{ http.ResponseWriter }

func (w noStoreWriter) WriteHeader(status int) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.ResponseWriter.WriteHeader(status)
}
func (w noStoreWriter) Write(data []byte) (int, error) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	return w.ResponseWriter.Write(data)
}
func (w noStoreWriter) Flush() {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}
func httpHandler(address string, writes bool) http.Handler {
	h := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		return server(core{address: address, key: r.Header.Get("X-Api-Key"), secret: r.Header.Get("X-Api-Secret"), writes: writes, registryAuth: registryCredentialsFromHeaders(r.Header)})
	}, &mcp.StreamableHTTPOptions{Stateless: true})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		w = noStoreWriter{w}
		if len(r.Header.Values("Origin")) != 0 {
			http.Error(w, "browser origins not supported", http.StatusForbidden)
			return
		}
		k, s := r.Header.Values("X-Api-Key"), r.Header.Values("X-Api-Secret")
		if len(k) != 1 || len(s) != 1 || !validCredential(k[0]) || !validCredential(s[0]) {
			http.Error(w, "credentials required", 401)
			return
		}
		if !validRegistryHeaders(r.Header) {
			http.Error(w, "invalid registry credentials", http.StatusBadRequest)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
		h.ServeHTTP(w, r)
	})
	return mux
}
func validCredential(s string) bool {
	return len(s) <= 1024 && s != "" && s == strings.TrimSpace(s) && !strings.ContainsAny(s, ",\r\n")
}
func main() {
	address := strings.TrimRight(os.Getenv("KOMODO_ADDRESS"), "/")
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		log.Fatal("invalid KOMODO_ADDRESS")
	}
	if _, err := publicRegistry(); err != nil {
		log.Fatal(err)
	}
	writes := os.Getenv("KOMODO_ENABLE_WRITES") == "true"
	if listen := os.Getenv("KOMODO_LISTEN"); listen != "" {
		srv := &http.Server{Addr: listen, Handler: httpHandler(address, writes), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024}
		log.Fatal(srv.ListenAndServe())
	}
	c := core{address: address, key: os.Getenv("KOMODO_API_KEY"), secret: os.Getenv("KOMODO_API_SECRET"), writes: writes}
	legacy := registryCredential{host: os.Getenv("KOMODO_REGISTRY_AUTH_HOST"), username: os.Getenv("KOMODO_REGISTRY_AUTH_USERNAME"), password: os.Getenv("KOMODO_REGISTRY_AUTH_PASSWORD")}
	c.registryAuth, err = parseRegistryCredentials(os.Getenv("KOMODO_REGISTRY_AUTH"), legacy)
	if err != nil {
		log.Fatal("invalid registry credentials")
	}
	if !validCredential(c.key) || !validCredential(c.secret) {
		log.Fatal("Core credentials required")
	}
	if err := server(c).Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal("MCP transport stopped")
	}
}
