package registry

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestRegistryRetryBound(t *testing.T) {
	for _, tc := range []struct {
		err   error
		calls int
	}{
		{errRegistryRead, 2},
		{errRegistryTransient, 2},
		{errRegistryRequest, 2},
		{errors.New("registry rate limited"), 1},
		{errors.New("registry response exceeds size limit"), 1},
	} {
		calls := 0
		_, _ = retryRegistry(context.Background(), func() (string, error) {
			calls++
			return "", tc.err
		})
		if calls != tc.calls {
			t.Fatalf("unexpected calls %d for %v", calls, tc.err)
		}
	}
}

func TestRegistrySizeLimitDistinct(t *testing.T) {
	res := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("abc"))}
	if _, err := registryBody(res, 2); err == nil || err.Error() != "registry response exceeds size limit" {
		t.Fatalf("unexpected error %v", err)
	}
}
