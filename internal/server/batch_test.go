package server

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestBatchDiscardsDataOnError(t *testing.T) {
	r := batch(context.Background(), []string{"typed-nil", "partial", "ok"}, func(_ context.Context, target string) (any, error) {
		switch target {
		case "typed-nil":
			var data object
			return data, errors.New("Core access denied")
		case "partial":
			return object{"fixture": "must not be returned"}, errors.New("Core access denied")
		default:
			return object{"status": "ok"}, nil
		}
	})
	if r.Complete || len(r.Results) != 3 {
		t.Fatal("expected partial batch")
	}
	for _, row := range r.Results[:2] {
		if row.Error != "Core access denied" || row.Data != nil {
			t.Fatalf("failed target retained data: %s", row.Target)
		}
		b, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		var wire object
		if err := json.Unmarshal(b, &wire); err != nil {
			t.Fatal(err)
		}
		if _, exists := wire["data"]; exists {
			t.Fatal("failed target exposed data field")
		}
	}
	if r.Results[2].Error != "" || r.Results[2].Data.(object)["status"] != "ok" {
		t.Fatal("successful target lost")
	}
}
