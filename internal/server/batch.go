package server

import (
	"context"
	"encoding/json"
	"sync"
	"time"
)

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
			// Failed targets never publish data, including typed nils and
			// partial values returned alongside an error.
			if e != nil {
				r.Results[i] = result{Target: t, Error: e.Error()}
				return
			}
			r.Results[i] = result{Target: t, Data: v}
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
