package xenon

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestSecondOrderScenarios(t *testing.T) {
	srv := newServer(t)
	for _, base := range []string{"/penpal/", "/safe/penpal/"} {
		if r := get(t, srv, base+"letters"); r.status != http.StatusOK || !strings.Contains(r.body, "Sam Example") {
			t.Errorf("%s: %d %q", base, r.status, r.body)
		}
		if r := post(t, srv, base+"profile", url.Values{"display_name": {"ab'cd"}}); r.status != http.StatusSeeOther {
			t.Errorf("%s save: %d", base, r.status)
		}
		r := get(t, srv, base+"letters")
		broken := r.status == http.StatusInternalServerError && strings.Contains(r.body, "near 'cd")
		if broken != (base == "/penpal/") {
			t.Errorf("%s with a quote: %d %q", base, r.status, r.body)
		}
		post(t, srv, base+"profile", url.Values{"display_name": {"ab''cd"}})
		if r := get(t, srv, base+"letters"); r.status != http.StatusOK {
			t.Errorf("%s with the quote doubled: %d", base, r.status)
		}
	}
}
