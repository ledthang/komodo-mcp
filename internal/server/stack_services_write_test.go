package server

import (
	"fmt"
	"net/http"
	"testing"
)

func TestSelectiveStackWrites(t *testing.T) {
	calls := 0
	upstream := fakeCore(t, func(w http.ResponseWriter, r *http.Request, req wireRequest) {
		if req.Type == "GetStack" {
			fmt.Fprint(w, `{"config":{"swarm_id":""}}`)
			return
		}
		calls++
		if req.Type != "PullStack" && req.Type != "DeployStack" {
			t.Error("unexpected operation")
		}
		services, ok := req.Params["services"].([]any)
		if !ok || len(services) != 1 || services[0] != "web" || req.Params["stack"] != "fixture" {
			t.Errorf("unexpected scope %v", req.Params)
		}
		fmt.Fprint(w, `{"_id":{"$oid":"update"},"status":"InProgress","success":false}`)
	})
	client := connect(t, gateway(t, upstream.URL, true).URL, "execute")
	invoke(t, client, "stack_pull", object{"target": "fixture", "services": []string{"web"}}, false)
	invoke(t, client, "stack_action", object{"stack": "fixture", "action": "deploy", "services": []string{"web"}}, false)
	for _, names := range [][]string{{"web", "web"}, {"--all"}, {"a b"}, {"*"}} {
		invoke(t, client, "stack_pull", object{"target": "fixture", "services": names}, true)
	}
	if calls != 2 {
		t.Fatalf("unexpected execute count %d", calls)
	}
}

func TestSelectiveSwarmRefused(t *testing.T) {
	upstream := fakeCore(t, func(w http.ResponseWriter, r *http.Request, req wireRequest) {
		if req.Type != "GetStack" {
			t.Error("unexpected execute on Swarm")
		}
		fmt.Fprint(w, `{"config":{"swarm_id":"swarm-fixture"}}`)
	})
	client := connect(t, gateway(t, upstream.URL, true).URL, "execute")
	invoke(t, client, "stack_action", object{"stack": "fixture", "action": "deploy", "services": []string{"web"}}, true)
	invoke(t, client, "stack_pull", object{"target": "fixture", "services": []string{"web"}}, true)
}
