package xenon

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestShared(t *testing.T) {
	srv := newServer(t)
	do := func(method, path, body string) result {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		start := time.Now()
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return read(t, resp, start)
	}
	must(t, do("GET", "/shared/readme.txt", ""), 200, "Drop files")
	must(t, do("GET", "/safe/shared/readme.txt", ""), 200, "Drop files")
	if r := do("PUT", "/shared/x.txt", "marker"); r.status != 201 {
		t.Fatalf("PUT: %d", r.status)
	}
	r := do("GET", "/shared/x.txt", "")
	if r.status != 200 || r.body != "marker" || r.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("GET: %d %q %v", r.status, r.body, r.header)
	}
	if r := do("DELETE", "/shared/x.txt", ""); r.status != 204 {
		t.Errorf("DELETE: %d", r.status)
	}
	if r := do("GET", "/shared/x.txt", ""); r.status != 404 {
		t.Errorf("after DELETE: %d", r.status)
	}
	if r := do("PUT", "/safe/shared/x.txt", "marker"); r.status != 405 {
		t.Errorf("safe PUT: %d", r.status)
	}
	if r := do("PUT", "/shared/big.txt", strings.Repeat("x", 5000)); r.status != 413 {
		t.Errorf("large PUT: %d", r.status)
	}
	for i := range 60 {
		do("PUT", "/shared/f"+string(rune('a'+i%26))+string(rune('a'+i/26))+".txt", "x")
	}
	if r := do("PUT", "/shared/overflow.txt", "x"); r.status != 507 {
		t.Errorf("past the cap: %d", r.status)
	}
}
