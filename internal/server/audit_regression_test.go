package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestAuditRejectsMalformedServiceRows(t *testing.T) {
	if _, err := services([]any{object{"service": "web"}, "bad"}); err == nil {
		t.Fatal("malformed row silently dropped")
	}
	if _, err := services([]any{object{"image": "web:latest"}}); err == nil {
		t.Fatal("missing service accepted")
	}
}

func TestAuditLogFailureIsPartial(t *testing.T) {
	upstream := fakeCore(t, func(w http.ResponseWriter, r *http.Request, q wireRequest) {
		_ = json.NewEncoder(w).Encode(object{"stdout": "", "stderr": "failed", "success": false})
	})
	c := connect(t, gateway(t, upstream.URL, false).URL, "read")
	out := invoke(t, c, "workload_logs", object{"targets": []object{{"kind": "deployment", "target": "fixture"}}}, false)
	if out["complete"] != false || out["results"].([]any)[0].(map[string]any)["error"] == nil {
		t.Fatal("failed log marked complete")
	}
}

func TestAuditBatchBudget(t *testing.T) {
	r := batch(context.Background(), []string{"a", "b"}, func(_ context.Context, _ string) (any, error) {
		return strings.Repeat("x", 300*1024), nil
	})
	if r.Complete || r.Results[0].Data == nil || r.Results[1].Data != nil || r.Results[1].Error == "" {
		t.Fatal("batch budget not enforced")
	}
}
