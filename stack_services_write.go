package main

import (
	"errors"
	"regexp"
)

var composeServiceName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")

func stackServiceParams(stack string, services []string) (object, error) {
	if !validTarget(stack) || len(services) > 20 {
		return nil, errors.New("invalid stack or too many services")
	}
	params := object{"stack": stack}
	if len(services) == 0 {
		return params, nil
	}
	seen := map[string]bool{}
	for _, service := range services {
		if !composeServiceName.MatchString(service) || seen[service] {
			return nil, errors.New("invalid or duplicate Compose service")
		}
		seen[service] = true
	}
	params["services"] = services
	return params, nil
}
