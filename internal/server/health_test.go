package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestFleetHealthPageCounts(t *testing.T) {
	upstream := fakeCore(t, func(w http.ResponseWriter, r *http.Request, q wireRequest) {
		_ = json.NewEncoder(w).Encode([]object{
			{"id": "a", "info": object{"state": "Running"}},
			{"id": "b", "info": object{"status": "Stopped"}},
			{"id": "c"},
		})
	})
	c := connect(t, gateway(t, upstream.URL, false).URL, "read")
	out := invoke(t, c, "fleet_health", object{"limit": 3}, false)
	// Normalize SDK numeric representations to the JSON wire format.
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var decoded object
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, row := range decoded["results"].([]any) {
		data := row.(map[string]any)["data"].(map[string]any)
		summary := data["summary"].(map[string]any)
		counts := summary["state_counts"].(map[string]any)
		if summary["scope"] != "page_only" || summary["unknown"] != float64(1) || counts["running"] != float64(1) || counts["stopped"] != float64(1) || data["possibly_more"] != true {
			t.Fatalf("incorrect page-local counts: %s", raw)
		}
	}
}
