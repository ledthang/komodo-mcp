package main

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestLiveReadOnlyCore is opt-in and reports counts, not inventory or credentials.
func TestLiveReadOnlyCore(t *testing.T) {
	address := strings.TrimRight(os.Getenv("KOMODO_TEST_ADDRESS"), "/")
	if address == "" {
		t.Skip("KOMODO_TEST_ADDRESS not set")
	}
	key, secret := os.Getenv("KOMODO_TEST_KEY"), os.Getenv("KOMODO_TEST_SECRET")
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || !validCredential(key) || !validCredential(secret) {
		t.Fatal("provide an HTTPS Core URL and a scoped read key and secret via environment")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	c := core{address: address, key: key, secret: secret}
	serverSide, clientSide := mcp.NewInMemoryTransports()
	ss, err := server(c).Connect(ctx, serverSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "komodo-smoke", Version: "1"}, nil).Connect(ctx, clientSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	nCalls, nBytes := 0, 0
	call := func(tool string, args object) object {
		t.Helper()
		r, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil || r.IsError {
			t.Fatalf("%s RPC failed", tool)
		}
		out, ok := r.StructuredContent.(map[string]any)
		if !ok {
			t.Fatalf("%s returned no structured result", tool)
		}
		encoded, _ := json.Marshal(out)
		nCalls++
		nBytes += len(encoded)
		return out
	}
	start := time.Now()
	caps := call("capabilities", object{})
	version, ok := caps["core_version"].(string)
	if !ok || version == "" {
		t.Fatal("Core version not available; check the target and read credentials")
	}
	counts := map[string]int{}
	for page := 0; page < 32; page++ {
		out := call("inventory", object{"page": page, "limit": 50})
		if out["complete"] != true {
			t.Fatal("incomplete inventory for this caller")
		}
		more := false
		for _, row := range out["results"].([]any) {
			r := row.(map[string]any)
			data := r["data"].(map[string]any)
			counts[r["target"].(string)] += int(data["count"].(float64))
			more = more || data["possibly_more"] == true
		}
		if !more {
			break
		}
		if page == 31 {
			t.Fatal("inventory page budget exhausted")
		}
	}
	seen := map[[2]string]bool{}
	runtimeStacks := map[string]bool{}
	for page := 0; page < 32; page++ {
		out := call("container_inventory", object{"page": page, "limit": 50})
		for _, row := range out["items"].([]any) {
			r := row.(map[string]any)
			id, _ := r["stack_id"].(string)
			svc, _ := r["service"].(string)
			k := [2]string{id, svc}
			if id == "" || svc == "" || seen[k] {
				t.Fatal("bulk runtime service missing a join key or returned a duplicate")
			}
			seen[k] = true
			runtimeStacks[id] = true
		}
		if out["possibly_more"] != true {
			break
		}
		if page == 31 {
			t.Fatal("runtime page budget exhausted")
		}
	}
	t.Logf("Core=%s servers=%d stacks=%d deployments=%d runtime_stacks=%d runtime_services=%d mcp_calls=%d structured_bytes=%d wall=%s", version, counts["ListServers"], counts["ListStacks"], counts["ListDeployments"], len(runtimeStacks), len(seen), nCalls, nBytes, time.Since(start).Round(time.Millisecond))
}
