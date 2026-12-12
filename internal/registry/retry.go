package registry

import (
	"context"
	"errors"
	"time"
)

var (
	errRegistryRead      = errors.New("registry response read failed")
	errRegistryRequest   = errors.New("registry request failed")
	errRegistryTransient = errors.New("registry temporarily unavailable")
)

// At most one retry, within the existing caller deadline. Never retry writes,
// rate limits, authorization failures, oversized responses or digest failures.
func retryRegistry[T any](ctx context.Context, call func() (T, error)) (T, error) {
	value, err := call()
	if !errors.Is(err, errRegistryRead) && !errors.Is(err, errRegistryRequest) && !errors.Is(err, errRegistryTransient) {
		return value, err
	}
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return value, err
	case <-timer.C:
		if ctx.Err() != nil {
			return value, err
		}
		return call()
	}
}
