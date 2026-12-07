package xenon

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCart(t *testing.T) {
	srv := newServer(t)
	do := func(method, path, body string, h ...string) result {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		for i := 0; i+1 < len(h); i += 2 {
			req.Header.Set(h[i], h[i+1])
		}
		start := time.Now()
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return read(t, resp, start)
	}
	session := "\xac\xed\x00\x05 inert .ywabc"
	for _, base := range []string{"/cart", "/safe/cart"} {
		safe := strings.HasPrefix(base, "/safe")
		r := do("GET", base+"/", "")
		if r.status != 200 || !strings.Contains(r.header.Get("Set-Cookie"), "Path="+base) {
			t.Fatalf("%s: %d %v", base, r.status, r.header)
		}
		if r := do("PUT", base+"/ywabc/session", session, "Content-Range", "bytes 0-21/22"); r.status != http.StatusConflict {
			t.Errorf("%s PUT: %d", base, r.status)
		}
		r = do("GET", base+"/", "", "Cookie", "JSESSIONID=.ywabc")
		if (r.header.Get("Set-Cookie") == "") == safe {
			t.Errorf("%s: session loaded=%v", base, r.header.Get("Set-Cookie") == "")
		}
		if r := do("GET", base+"/", "", "Cookie", "JSESSIONID=.ywother"); r.header.Get("Set-Cookie") == "" {
			t.Errorf("%s: an ID with no file was loaded", base)
		}
	}
	// A PUT without Content-Range writes nothing.
	do("PUT", "/cart/ywplain/session", session)
	if r := do("GET", "/cart/", "", "Cookie", "JSESSIONID=.ywplain"); r.header.Get("Set-Cookie") == "" {
		t.Error("a whole PUT was loaded as a session")
	}
}
