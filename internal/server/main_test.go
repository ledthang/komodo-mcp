package server

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/ledthang/komodo-mcp/internal/core"
	"github.com/ledthang/komodo-mcp/internal/redact"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func connect(t testing.TB, endpoint, key string) *mcp.ClientSession {
	t.Helper()
	transport := transportFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header.Set("X-Api-Key", key)
		r.Header.Set("X-Api-Secret", "secret-"+key)
		return http.DefaultTransport.RoundTrip(r)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).
		Connect(ctx, &mcp.StreamableClientTransport{Endpoint: endpoint + "/mcp", HTTPClient: &http.Client{Transport: transport, Timeout: 10 * time.Second}, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

type wireRequest struct {
	Type   string         `json:"type"`
	Params map[string]any `json:"params"`
}

func fakeCore(t testing.TB, f func(http.ResponseWriter, *http.Request, wireRequest)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Error("unexpected Core method")
			w.WriteHeader(405)
			return
		}
		var req wireRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Type == "" || req.Params == nil {
			t.Error("bad RPC")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		f(w, r, req)
	}))
	t.Cleanup(srv.Close)
	return srv
}
func gateway(t testing.TB, url string, writes bool) *httptest.Server {
	t.Helper()
	h := httptest.NewServer(httpHandler(url, writes))
	t.Cleanup(h.Close)
	return h
}
func invoke(t testing.TB, c *mcp.ClientSession, name string, args object, wantError bool) object {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	result, err := c.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError != wantError {
		t.Fatalf("%s error=%v content=%+v", name, result.IsError, result.Content)
	}
	if wantError {
		return nil
	}
	r, ok := result.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("%s unexpected structured response %T", name, result.StructuredContent)
	}
	return r
}
func TestHTTPIsolationAndMissingCredentials(t *testing.T) {
	var calls atomic.Int64
	var revoked atomic.Bool
	core := fakeCore(t, func(w http.ResponseWriter, r *http.Request, req wireRequest) {
		calls.Add(1)
		key := r.Header.Get("X-Api-Key")
		if r.URL.Path != "/read" || r.Header.Get("X-Api-Secret") != "secret-"+key {
			t.Error("upstream credentials/path mismatch")
		}
		if key == "a" && revoked.Load() {
			http.Error(w, "never expose secret-a", 401)
			return
		}
		_ = json.NewEncoder(w).Encode([]object{{"name": key, "id": req.Type, "config": object{"password": "must-not-be-shown"}}})
	})
	g := gateway(t, core.URL, false)
	for _, duplicate := range []bool{false, true} {
		req, _ := http.NewRequest("POST", g.URL+"/mcp", strings.NewReader("{}"))
		if duplicate {
			req.Header.Add("X-Api-Key", "a")
			req.Header.Add("X-Api-Key", "b")
			req.Header.Set("X-Api-Secret", "secret-a")
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Fatalf("expected 401, got %d", res.StatusCode)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("unauthenticated request reached Core")
	}
	a, b := connect(t, g.URL, "a"), connect(t, g.URL, "b")
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sess, key, other := a, "a", "b"
			if i%2 != 0 {
				sess, key, other = b, "b", "a"
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "inventory", Arguments: object{"limit": 10}})
			if err != nil || res.IsError {
				errs <- fmt.Sprintf("call failed: %v", err)
				return
			}
			raw, _ := json.Marshal(res.StructuredContent)
			data := string(raw)
			if strings.Count(data, fmt.Sprintf("\"name\":%q", key)) != 3 || strings.Contains(data, fmt.Sprintf("\"name\":%q", other)) || strings.Contains(data, "must-not-be-shown") {
				errs <- data
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
	if calls.Load() != 24 {
		t.Errorf("unexpected upstream call count %d", calls.Load())
	}
	revoked.Store(true)
	result := invoke(t, a, "inventory", object{}, false)
	raw, _ := json.Marshal(result)
	if result["complete"] != false || strings.Contains(string(raw), "secret-a") {
		t.Fatalf("revocation/redaction: %s", raw)
	}
	if invoke(t, b, "inventory", object{}, false)["complete"] != true {
		t.Fatal("revocation affected other caller")
	}
}
func TestBoundedBatchPagination(t *testing.T) {
	var calls atomic.Int64
	core := fakeCore(t, func(w http.ResponseWriter, r *http.Request, req wireRequest) {
		calls.Add(1)
		page, limit := int(req.Params["page"].(float64)), int(req.Params["limit"].(float64))
		if req.Type != "ListAllStackServices" || limit != 20 {
			t.Error("wrong Core RPC or limit")
		}
		data := []object{}
		for i := page * limit; i < min((page+1)*limit, 46); i++ {
			data = append(data, object{"stack_id": fmt.Sprint(i), "service": "web", "image": "web:1", "container": object{"image_id": "sha256:fixture", "env": "redact-me"}})
		}
		_ = json.NewEncoder(w).Encode(data)
	})
	c := connect(t, gateway(t, core.URL, false).URL, "read")
	ids := map[string]bool{}
	for p := range 3 {
		x := invoke(t, c, "container_inventory", object{"page": p, "limit": 20}, false)
		if x["possibly_more"] != (p < 2) {
			t.Fatalf("wrong page status: %v", x)
		}
		for _, r := range x["items"].([]any) {
			o := r.(map[string]any)
			id := o["stack_id"].(string)
			if ids[id] || o["update_available"] != nil || o["container"].(map[string]any)["env"] != nil {
				t.Fatalf("bad or duplicate row: %v", o)
			}
			ids[id] = true
		}
	}
	if len(ids) != 46 || calls.Load() != 3 {
		t.Fatalf("coverage=%d calls=%d", len(ids), calls.Load())
	}
}
func TestPartialAndEmpty(t *testing.T) {
	core := fakeCore(t, func(w http.ResponseWriter, r *http.Request, req wireRequest) {
		switch req.Type {
		case "ListServers":
			fmt.Fprint(w, "null")
		case "ListStacks":
			fmt.Fprint(w, "[]")
		default:
			http.Error(w, "sensitive output", 403)
		}
	})
	c := connect(t, gateway(t, core.URL, false).URL, "read")
	x := invoke(t, c, "inventory", object{}, false)
	rows := x["results"].([]any)
	raw, _ := json.Marshal(x)
	if x["complete"] != false || rows[0].(map[string]any)["error"] == nil || rows[1].(map[string]any)["error"] != nil || rows[2].(map[string]any)["error"] != "Core access denied" || strings.Contains(string(raw), "sensitive output") {
		t.Fatalf("bad partial result: %s", raw)
	}
}
func TestWritesRequireOptInAndDelegatePermissions(t *testing.T) {
	var calls atomic.Int64
	core := fakeCore(t, func(w http.ResponseWriter, r *http.Request, req wireRequest) {
		calls.Add(1)
		if req.Type != "StartStack" || r.URL.Path != "/execute" {
			t.Error("unexpected execute or permission preflight")
		}
		if r.Header.Get("X-Api-Key") != "execute" || req.Params["stack"] != "allowed" {
			w.WriteHeader(403)
			return
		}
		fmt.Fprint(w, "\x7b\"_id\":{\"$oid\":\"test-update-id\"},\"status\":\"InProgress\",\"success\":false,\"logs\":[\"private\"]\x7d")
	})
	off := connect(t, gateway(t, core.URL, false).URL, "execute")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	list, err := off.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range list.Tools {
		if tool.Name == "stack_action" {
			t.Fatal("write exposed by default")
		}
	}
	g := gateway(t, core.URL, true)
	ro := connect(t, g.URL, "read")
	rw := connect(t, g.URL, "execute")
	invoke(t, ro, "stack_action", object{"stack": "allowed", "action": "start"}, true)
	invoke(t, rw, "stack_action", object{"stack": "denied", "action": "start"}, true)
	x := invoke(t, rw, "stack_action", object{"stack": "allowed", "action": "start"}, false)
	upd := x["update"].(map[string]any)
	if x["status"] != "submitted" || upd["id"] != "test-update-id" || upd["success"] != nil || upd["logs"] != nil || calls.Load() != 3 {
		t.Fatalf("bad submission or retries: %v (%d calls)", x, calls.Load())
	}
}
func TestCoreRedirectLimitsAndTimeout(t *testing.T) {
	var follow atomic.Int64
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { follow.Add(1) }))
	defer redirect.Close()
	remote := fakeCore(t, func(w http.ResponseWriter, r *http.Request, req wireRequest) {
		switch req.Type {
		case "Redirect":
			http.Redirect(w, r, redirect.URL, http.StatusTemporaryRedirect)
		case "Oversize":
			fmt.Fprint(w, strings.Repeat("x", 2*1024*1024+1))
		default:
			<-r.Context().Done()
		}
	})
	c := core.Client{Address: remote.URL, Key: "k", Secret: "s"}
	var out object
	if err := c.Call(context.Background(), "/read/Redirect", object{}, &out); err == nil || follow.Load() != 0 {
		t.Fatalf("redirect was followed or ignored: %v", err)
	}
	if err := c.Call(context.Background(), "/read/Oversize", object{}, &out); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("unexpected size result: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := c.Call(ctx, "/read/Slow", object{}, &out); err == nil {
		t.Fatal("missing timeout")
	}
}
func TestOutputRedaction(t *testing.T) {
	log, cut := redact.Log("old\npassword: hidden\nok current-secret\n"+strings.Repeat("z ", 5000), 3, "current-secret")
	if !cut.Truncated || len(log) > 4096 || strings.Contains(log, "hidden") || strings.Contains(log, "current-secret") {
		t.Fatal("unsafe log")
	}
	short, _ := redact.Log("AUTHORIZATION: hidden\nok current-secret\nnormal", 3, "current-secret")
	if !strings.Contains(short, "[REDACTED]") || strings.Contains(short, "current-secret") || !strings.Contains(short, "normal") {
		t.Fatal("incorrect short redaction")
	}
	view := inspectView(object{"Id": "public", "Args": []string{"private"}, "Config": object{"Env": []string{"secret=hidden"}, "Labels": object{"org.opencontainers.image.version": "1.2.3", "other": "private"}}})
	raw, _ := json.Marshal(view)
	if !strings.Contains(string(raw), "1.2.3") || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "hidden") {
		t.Fatalf("unsafe projection: %s", raw)
	}
}

func TestLogAndTypedPatch(t *testing.T) {
	var writes atomic.Int64
	upstream := fakeCore(t, func(w http.ResponseWriter, r *http.Request, q wireRequest) {
		switch q.Type {
		case "GetStackLog":
			svc, ok := q.Params["services"].([]any)
			if !ok || len(svc) != 1 || svc[0] != "web" || q.Params["stack"] != "s" {
				t.Error("wrong exact stack/service")
			}
			_ = json.NewEncoder(w).Encode(object{"stdout": "ready\nauthorization: do-not-forward\nsecret-writer", "stderr": "", "success": true, "command": "private command"})
		case "GetDeploymentLog":
			w.WriteHeader(403)
		case "UpdateDeployment":
			writes.Add(1)
			cfg, _ := q.Params["config"].(map[string]any)
			if r.URL.Path != "/write" || q.Params["id"] != "id1" || len(cfg) != 1 || cfg["send_alerts"] != false {
				t.Errorf("wrong patch: %+v", q)
			}
			_ = json.NewEncoder(w).Encode(object{"_id": object{"$oid": "id1"}, "name": "one", "config": object{"environment": "secret value"}})
		default:
			t.Errorf("unexpected incoming RPC: %s", q.Type)
		}
	})
	c := connect(t, gateway(t, upstream.URL, true).URL, "writer")
	o := invoke(t, c, "workload_logs", object{"targets": []object{{"kind": "stack", "target": "s", "service": "web"}, {"kind": "deployment", "target": "denied"}}}, false)
	raw, _ := json.Marshal(o)
	if o["complete"] != false || !strings.Contains(string(raw), "ready") || !strings.Contains(string(raw), "REDACTED") || strings.Contains(string(raw), "secret-writer") || strings.Contains(string(raw), "private command") || strings.Contains(string(raw), "do-not-forward") {
		t.Fatalf("unsafe logs: %s", raw)
	}
	x := invoke(t, c, "resource_config_update", object{"id": "id1", "config": object{"send_alerts": false}}, false)
	if x["id"] != "id1" || x["config"] != nil || writes.Load() != 1 {
		t.Fatalf("unexpected write response: %v", x)
	}
	res, err := c.CallTool(context.Background(), &mcp.CallToolParams{Name: "resource_config_update", Arguments: object{"id": "id1", "config": object{"environment": "ignored"}}})
	if err == nil && !res.IsError {
		t.Fatal("unknown patch field accepted")
	}
	if writes.Load() != 1 {
		t.Fatal("unknown patch field reached Core")
	}
}

func TestBrowserOriginRejectedAndResponsesNotStored(t *testing.T) {
	remote := fakeCore(t, func(w http.ResponseWriter, r *http.Request, q wireRequest) { t.Error("origin attempt reached Core") })
	h := httpHandler(remote.URL, false)
	req := httptest.NewRequest("POST", "http://localhost/mcp", strings.NewReader("{}"))
	req.Header.Set("Origin", "https://example.invalid")
	req.Header.Set("X-Api-Key", "test")
	req.Header.Set("X-Api-Secret", "secret-test")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("unexpected response %d %v", w.Code, w.Header())
	}
	w = httptest.NewRecorder()
	wrapped := noStoreWriter{w}
	wrapped.Header().Set("Cache-Control", "no-cache")
	wrapped.Flush()
	if !strings.Contains(w.Result().Header.Get("Cache-Control"), "no-store") {
		t.Fatal("stream response can be stored")
	}
}

func TestStandaloneImageEvidenceDoesNotPretendToInspect(t *testing.T) {
	remote := fakeCore(t, func(w http.ResponseWriter, r *http.Request, q wireRequest) {
		if q.Type != "ListDeployments" {
			t.Errorf("unexpected extra Core permission: %s", q.Type)
		}
		_ = json.NewEncoder(w).Encode([]object{{"id": "one", "name": "deployment", "info": object{"image": "app:latest"}}})
	})
	c := connect(t, gateway(t, remote.URL, false).URL, "read")
	x := invoke(t, c, "image_inventory", object{"kind": "deployment", "limit": 3}, false)
	o := x["items"].([]any)[0].(map[string]any)
	if o["core_image_reference"] != "app:latest" || o["runtime_image_id"] != nil || o["app_version"] != nil || o["registry_digest"] != nil {
		t.Fatalf("unexpected evidence: %v", o)
	}
}

func TestCanaryHTTPChecklistScript(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	upstream := fakeCore(t, func(w http.ResponseWriter, r *http.Request, q wireRequest) {
		key, secret := r.Header.Get("X-Api-Key"), r.Header.Get("X-Api-Secret")
		if secret != "secret-"+key {
			w.WriteHeader(401)
			return
		}
		switch q.Type {
		case "GetVersion":
			fmt.Fprint(w, "{\"version\":\"2.3.4\"}")
		case "ListStacks":
			_ = json.NewEncoder(w).Encode([]object{{"id": key, "name": "stack-" + key}})
		case "ListDeployments", "ListServers":
			fmt.Fprint(w, "[]")
		default:
			t.Errorf("unexpected Core call: %s", q.Type)
		}
	})
	g := gateway(t, upstream.URL, false)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "../../scripts/smoke-http.py")
	cmd.Env = append(os.Environ(), "KOMODO_TEST_MCP_URL="+g.URL+"/mcp", "KOMODO_TEST_KEY=a", "KOMODO_TEST_SECRET=secret-a",
		"KOMODO_TEST_KEY_B=b", "KOMODO_TEST_SECRET_B=secret-b", "KOMODO_TEST_A_VISIBLE_STACK=stack-a", "KOMODO_TEST_A_HIDDEN_STACK=stack-b", "KOMODO_TEST_B_VISIBLE_STACK=stack-b", "KOMODO_TEST_B_HIDDEN_STACK=stack-a")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("canary script failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "PASS wrong secret") {
		t.Fatalf("script did not exercise end-to-end auth: %s", out)
	}
}

func TestStackConfigIsTypedAndSingleTarget(t *testing.T) {
	var calls atomic.Int64
	upstream := fakeCore(t, func(w http.ResponseWriter, r *http.Request, q wireRequest) {
		calls.Add(1)
		switch q.Type {
		case "GetStack":
			if r.URL.Path != "/read" || q.Params["stack"] != "fixture" {
				t.Error("wrong GetStack wire")
			}
		case "CreateStack":
			cfg, _ := q.Params["config"].(map[string]any)
			if r.URL.Path != "/write" || q.Params["name"] != "fixture" || len(cfg) != 1 || cfg["poll_for_updates"] != false {
				t.Error("wrong CreateStack wire")
			}
		case "UpdateStack":
			cfg, _ := q.Params["config"].(map[string]any)
			if r.URL.Path != "/write" || q.Params["id"] != "stack-id" || len(cfg) != 1 || cfg["send_alerts"] != false {
				t.Error("wrong UpdateStack wire")
			}
		default:
			t.Errorf("unexpected operation %s", q.Type)
		}
		_ = json.NewEncoder(w).Encode(object{"_id": object{"$oid": "stack-id"}, "name": "fixture", "config": object{"send_alerts": false, "secret": "not exported"}})
	})
	c := connect(t, gateway(t, upstream.URL, true).URL, "writer")
	x := invoke(t, c, "resource_config_get", object{"kind": "stack", "target": "fixture"}, false)
	if x["kind"] != "stack" || x["config"].(map[string]any)["secret"] != nil {
		t.Fatalf("wrong projection: %v", x)
	}
	for _, v := range []struct {
		name string
		args object
	}{
		{"resource_create", object{"kind": "stack", "name": "fixture", "config": object{"poll_for_updates": false}}},
		{"resource_config_update", object{"kind": "stack", "id": "stack-id", "config": object{"send_alerts": false}}},
	} {
		x := invoke(t, c, v.name, v.args, false)
		if x["id"] != "stack-id" || x["config"] != nil {
			t.Fatalf("unsafe write reply: %v", x)
		}
	}
	if calls.Load() != 3 {
		t.Fatalf("expected exactly three Core operations, got %d", calls.Load())
	}
}

func TestReadOnlyBenchmarkFixture(t *testing.T) {
	var requests atomic.Int64
	const stacks, running = 48, 44
	upstream := fakeCore(t, func(w http.ResponseWriter, r *http.Request, q wireRequest) {
		requests.Add(1)
		rows := []object{}
		switch q.Type {
		case "GetVersion":
			_ = json.NewEncoder(w).Encode(object{"version": "2.3.4"})
			return
		case "ListStackServices":
			for i := range running {
				id := fmt.Sprintf("id-%02d", i)
				if q.Params["stack"] == id {
					rows = append(rows, object{"stack_id": id, "service": "web"})
					break
				}
			}
			_ = json.NewEncoder(w).Encode(rows)
			return
		case "ListStacks":
			for i := range stacks {
				rows = append(rows, object{"id": fmt.Sprintf("id-%02d", i)})
			}
		case "ListAllStackServices":
			for i := range running {
				rows = append(rows, object{"stack_id": fmt.Sprintf("id-%02d", i), "service": "web"})
			}
		case "ListServers", "ListDeployments":
			rows = append(rows, object{"id": q.Type})
		default:
			t.Error("unexpected Core operation")
		}
		limit, page := int(q.Params["limit"].(float64)), int(q.Params["page"].(float64))
		_ = json.NewEncoder(w).Encode(rows[min(page*limit, len(rows)):min((page+1)*limit, len(rows))])
	})
	runReadOnlyCoreAudit(t, core.Client{Address: upstream.URL, Key: "fixture", Secret: "fixture-secret"}, "all")
	if n := requests.Load(); n != 5+stacks {
		t.Fatalf("unexpected benchmark count: %d", n)
	}
}
