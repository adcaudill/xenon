package xenon

import (
	"net/http"
	"testing"
)

func TestPrivacyPages(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/join"), 200, `-webkit-text-security`, "/rec/bundle")
	mustNot(t, get(t, srv, "/safe/join"), `-webkit-text-security`)
	must(t, get(t, srv, "/password/new?token=x"), 200, "location.href", "/g/collect")
	must(t, get(t, srv, "/benefits/enroll"), 200, `name="ssn"`, "/v1/t")
	must(t, get(t, srv, "/subscribe"), 200, "ud[em]")
	for _, p := range []string{"/rec/bundle", "/g/collect", "/v1/t", "/tr"} {
		resp, err := http.Post(srv.URL+p, "text/plain", nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
}
