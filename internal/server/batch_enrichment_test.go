package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestBatchInspectAndMetricsPermissions(t *testing.T) {
	upstream := fakeCore(t, func(w http.ResponseWriter, r *http.Request, q wireRequest) {
		if r.Header.Get("X-Api-Key") != "scoped" {
			t.Error("wrong caller identity")
		}
		switch q.Type {
		case "InspectStackContainer":
			w.WriteHeader(403)
		case "InspectDeploymentContainer":
			_ = json.NewEncoder(w).Encode(object{"Id": "fixture"})
		case "GetSystemStats":
			_ = json.NewEncoder(w).Encode(object{"cpu_perc": 10})
		default:
			t.Errorf("unexpected RPC %s", q.Type)
		}
	})
	c := connect(t, gateway(t, upstream.URL, false).URL, "scoped")
	inspected := invoke(t, c, "container_inspect_batch", object{"targets": []object{{"kind": "stack", "target": "denied", "service": "web"}, {"kind": "deployment", "target": "allowed"}}}, false)
	if inspected["complete"] != false || inspected["results"].([]any)[1].(map[string]any)["data"] == nil {
		t.Fatal("inspect permission denial affected other target")
	}
	metrics := invoke(t, c, "server_metrics_batch", object{"servers": []string{"a", "b"}}, false)
	if metrics["complete"] != true {
		t.Fatal("metrics failed")
	}
}
