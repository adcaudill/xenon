package xenon

import (
	"strings"
	"testing"
)

func TestContentScenarios(t *testing.T) {
	srv := newServer(t)
	if r := get(t, srv, "/debug.log"); r.status != 200 || !strings.Contains(r.body, "DEBUG") {
		t.Errorf("debug.log: %d", r.status)
	}
	if r := get(t, srv, "/uploads/"); !strings.Contains(r.body, "<title>Index of /uploads/</title>") {
		t.Error("uploads listing")
	}
	if r := get(t, srv, "/static/js/"); !strings.Contains(r.body, "<title>Index of /static/js</title>") {
		t.Error("static/js listing")
	}
	if r := get(t, srv, "/safe/assets/"); r.status != 403 {
		t.Errorf("safe assets: %d", r.status)
	}
	if r := get(t, srv, "/old/"); r.status != 200 {
		t.Errorf("old site: %d", r.status)
	}
	if r := get(t, srv, "/uploads/nothing"); r.status != 404 {
		t.Errorf("unknown upload: %d", r.status)
	}
}
