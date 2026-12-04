package xenon

import (
	"strings"
	"testing"
)

func TestBackups(t *testing.T) {
	srv := newServer(t)
	if r := get(t, srv, "/legacy/default.aspx.bak"); r.status != 200 || !strings.Contains(r.body, "<%@ Page") {
		t.Errorf("source backup: %d", r.status)
	}
	if r := get(t, srv, "/legacy.zip"); !strings.HasPrefix(r.body, "PK\x03\x04") {
		t.Error("legacy.zip is not a zip")
	}
	if r := get(t, srv, "/backup.sql"); !strings.HasPrefix(r.body, "-- MySQL dump") {
		t.Error("backup.sql is not a dump")
	}
	if a, b := get(t, srv, "/safe/report.php").body, get(t, srv, "/safe/report.php.bak").body; a != b {
		t.Error("report.php.bak should be served as the page itself")
	}
	if r := get(t, srv, "/safe/docs/nothing.bak"); r.status != 200 || !strings.Contains(r.body, "/safe/docs/nothing.bak") {
		t.Errorf("soft 404: %d", r.status)
	}
	if r := get(t, srv, "/about.bak"); r.status != 404 {
		t.Errorf("unknown backups should 404, got %d", r.status)
	}
}
