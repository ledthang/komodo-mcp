package server

import (
	"context"
	"encoding/json"
	"github.com/ledthang/komodo-mcp/internal/config"
	"github.com/ledthang/komodo-mcp/internal/core"
	"net/url"
	"os"
	"sort"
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
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || !config.ValidCredential(key) || !config.ValidCredential(secret) {
		t.Fatal("provide an HTTPS Core URL and a scoped read key and secret via environment")
	}

	runReadOnlyCoreAudit(t, core.Client{Address: address, Key: key, Secret: secret}, os.Getenv("KOMODO_TEST_PARITY"))
}

func runReadOnlyCoreAudit(t *testing.T, c core.Client, parity string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	meter := &core.Meter{}
	c.Meter = meter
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
	stackIDs := map[string]bool{}
	for page := 0; page < 32; page++ {
		out := call("inventory", object{"page": page, "limit": 50})
		if out["complete"] != true {
			t.Fatal("incomplete inventory for this caller")
		}
		more := false
		for _, row := range out["results"].([]any) {
			r := row.(map[string]any)
			data := r["data"].(map[string]any)
			items := data["items"].([]any)
			counts[r["target"].(string)] += len(items)
			if r["target"] == "ListStacks" {
				for _, item := range items {
					row := item.(map[string]any)
					id := wireID(row)
					if id == "" || stackIDs[id] {
						t.Fatal("inventory has a missing or duplicate stack ID")
					}
					stackIDs[id] = true
				}
			}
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
	for id := range runtimeStacks {
		if !stackIDs[id] {
			t.Fatal("bulk runtime contains stack not present in caller inventory")
		}
	}
	t.Logf("Core=%s servers=%d stacks=%d deployments=%d runtime_stacks=%d runtime_services=%d mcp_calls=%d core_calls=%d structured_bytes=%d core_response_bytes=%d wall=%s", version, counts["ListServers"], len(stackIDs), counts["ListDeployments"], len(runtimeStacks), len(seen), nCalls, meter.Calls.Load(), nBytes, meter.ResponseBytes.Load(), time.Since(start).Round(time.Millisecond))
	if parity == "" {
		return
	}
	if parity != "sample" && parity != "all" {
		t.Fatal("KOMODO_TEST_PARITY must be sample or all")
	}
	ids := make([]string, 0, len(stackIDs))
	for id := range stackIDs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if parity == "sample" {
		picked := []string{}
		pickedDown := false
		for _, id := range ids {
			if !runtimeStacks[id] && !pickedDown {
				picked = append(picked, id)
				pickedDown = true
				break
			}
		}
		for _, id := range ids {
			if runtimeStacks[id] && len(picked) < 4 {
				picked = append(picked, id)
			}
		}
		ids = picked
	}
	c0, b0, n0, w0 := meter.Calls.Load(), meter.ResponseBytes.Load(), nCalls, time.Now()
	structured0 := nBytes
	expected := map[string]int{}
	for k := range seen {
		expected[k[0]]++
	}
	for pos := 0; pos < len(ids); pos += 20 {
		chunk := ids[pos:min(pos+20, len(ids))]
		out := call("stack_services", object{"stacks": chunk})
		if out["complete"] != true {
			t.Fatal("granular parity check incomplete")
		}
		for _, val := range out["results"].([]any) {
			r := val.(map[string]any)
			id := r["target"].(string)
			records := r["data"].([]any)
			if len(records) != expected[id] {
				t.Fatal("bulk and single-stack service count differs; retry against steady fleet")
			}
			checked := map[string]bool{}
			for _, rec := range records {
				row := rec.(map[string]any)
				service, _ := row["service"].(string)
				if checked[service] || !seen[[2]string{id, service}] {
					t.Fatal("bulk and single-stack service keys differ")
				}
				checked[service] = true
			}
		}
	}
	t.Logf("parity=%s stacks=%d mcp_calls=%d single_stack_core_calls=%d structured_bytes=%d core_response_bytes=%d wall=%s", parity, len(ids), nCalls-n0, meter.Calls.Load()-c0, nBytes-structured0, meter.ResponseBytes.Load()-b0, time.Since(w0).Round(time.Millisecond))
}
