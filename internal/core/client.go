package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

type Client struct {
	Address, Key, Secret string
	Writes               bool
	Meter                *Meter
}

var slots = make(chan struct{}, 4)
var client = &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type Meter struct {
	Calls         atomic.Int64
	ResponseBytes atomic.Int64
}

func (c Client) Call(ctx context.Context, route string, params any, out any) error {
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	parts := strings.Split(strings.TrimPrefix(route, "/"), "/")
	if len(parts) != 2 {
		return errors.New("invalid RPC route")
	}
	b, err := json.Marshal(map[string]any{"type": parts[1], "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Address+"/"+parts[0], bytes.NewReader(b))
	if err != nil {
		return errors.New("request construction failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Api-Key", c.Key)
	req.Header.Set("X-Api-Secret", c.Secret)
	meter := c.Meter
	if meter != nil {
		meter.Calls.Add(1)
	}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("Core connection failed or timed out")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		switch res.StatusCode {
		case 401:
			return errors.New("Core authentication failed")
		case 403:
			return errors.New("Core access denied")
		case 429:
			return errors.New("Core rate limited")
		default:
			return fmt.Errorf("Core HTTP %d", res.StatusCode)
		}
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 2*1024*1024+1))
	if err != nil {
		return errors.New("Core response read failed")
	}
	if meter != nil {
		meter.ResponseBytes.Add(int64(len(data)))
	}
	if len(data) > 2*1024*1024 {
		return errors.New("Core response exceeds 2 MiB")
	}
	if json.Unmarshal(data, out) != nil {
		return errors.New("unexpected Core response")
	}
	return nil
}
