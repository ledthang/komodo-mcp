package server

import (
	"errors"
)

func pick(in object, keys ...string) object {
	out := object{}
	for _, k := range keys {
		if v, ok := in[k]; ok {
			out[k] = v
		}
	}
	return out
}
func services(v any) ([]object, error) {
	out := []object{}
	rows, ok := v.([]any)
	if !ok || rows == nil {
		return nil, errors.New("invalid Core services")
	}
	for _, row := range rows {
		if x, ok := row.(map[string]any); ok && validService(x) {
			p := compactService(x)
			p["update_available"] = nil
			if b, ok := x["update_available"].(bool); ok {
				p["update_available"] = b
			}
			out = append(out, p)
		} else {
			return nil, errors.New("invalid Core service row")
		}
	}
	return out, nil
}
func compact(x object) object {
	p := pick(x, "name", "id", "_id", "tags")
	if info, ok := x["info"].(map[string]any); ok {
		q := pick(info, "state", "status", "server_id", "server_name", "image", "latest_image", "version", "region", "update_available", "project_missing")
		if v, ok := info["services"]; ok {
			rows, err := services(v)
			if err != nil {
				q["services_error"] = err.Error()
			} else {
				q["services"] = rows
			}
		}
		p["info"] = q
	}
	return p
}
