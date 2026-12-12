package registry

import "strings"

func validCredential(s string) bool {
	return len(s) <= 1024 && s != "" && s == strings.TrimSpace(s) && !strings.ContainsAny(s, ",\r\n")
}
