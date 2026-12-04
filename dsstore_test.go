package xenon

import (
	"strings"
	"testing"
)

func TestDSStores(t *testing.T) {
	srv := newServer(t)
	for p := range dsStores {
		if r := get(t, srv, p); r.status != 200 || !strings.HasPrefix(r.body, "\x00\x00\x00\x01Bud1") {
			t.Errorf("%s: %d", p, r.status)
		}
	}
	if r := get(t, srv, "/release-notes-internal.html"); r.status != 200 {
		t.Errorf("release notes: %d", r.status)
	}
	if r := get(t, srv, "/static/.DS_Store"); r.status != 404 {
		t.Errorf("unknown .DS_Store: %d", r.status)
	}
}
