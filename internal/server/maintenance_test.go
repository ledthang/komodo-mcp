package server

import (
	"strings"
	"testing"
)

func TestMaintenanceEvidence(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	o := object{"Image": id, "state": object{"Running": true, "OOMKilled": false}}
	if v := maintenanceEvidence(o, id); v["status"] != "running_health_unknown" || v["application_ready"] != nil {
		t.Fatal(v)
	}
	o["health"] = object{"Status": "healthy"}
	if v := maintenanceEvidence(o, id); v["status"] != "docker_verified" {
		t.Fatal(v)
	}
	if v := maintenanceEvidence(o, "sha256:"+strings.Repeat("b", 64)); v["status"] != "image_mismatch" {
		t.Fatal(v)
	}
}
