package xenon

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCGIBin(t *testing.T) {
	srv := newServer(t)
	post := func(path, body string) result {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
		req.URL.Opaque = path
		start := time.Now()
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return read(t, resp, start)
	}
	trav := "/cgi-bin/" + strings.Repeat(".%2e/", 6) + "bin/sh"
	if r := post(trav, "echo Content-Type: text/plain; echo; echo yw$((1234+4321))"); r.status != 200 || !strings.Contains(r.body, "yw5555") {
		t.Errorf("echo: %d %q", r.status, r.body)
	}
	if r := post(trav, "id"); r.status != 500 {
		t.Errorf("anything else: %d", r.status)
	}
	if r := post("/cgi-bin/x/bin/sh", "echo yw$((1+2))"); r.status != 403 {
		t.Errorf("without traversal: %d", r.status)
	}
	if r := get(t, srv, "/cgi-bin/"); r.status != 403 {
		t.Errorf("GET /cgi-bin/: %d", r.status)
	}
}
