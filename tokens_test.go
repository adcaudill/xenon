package xenon

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestTokenScenarios(t *testing.T) {
	srv := newServer(t)
	a := get(t, srv, "/arcade/").header.Get("Set-Cookie")
	b := get(t, srv, "/arcade/").header.Get("Set-Cookie")
	if !strings.HasPrefix(a, "arcade_sid=") || a == b {
		t.Errorf("arcade: %q, %q", a, b)
	}
	for _, path := range []string{"/kiosk/", "/safe/kiosk/"} {
		r := post(t, srv, path, url.Values{})
		if c := r.header.Get("Set-Cookie"); !strings.HasPrefix(c, "kioskSession=") {
			t.Errorf("%s: %q", path, c)
		}
		if g := get(t, srv, path); g.header.Get("Set-Cookie") != "" || !strings.Contains(g.body, `value="Generate"`) {
			t.Errorf("%s: a GET sets nothing and shows the form", path)
		}
	}
}

func TestJSONPScenarios(t *testing.T) {
	srv := newServer(t)
	if r := get(t, srv, "/weather/"); r.header.Get("Content-Security-Policy") != "script-src 'self'" || !strings.Contains(r.body, "/weather/forecast.js") {
		t.Errorf("page: %v", r.header)
	}
	if r := get(t, srv, "/weather/api?callback="+url.QueryEscape("x=1;y(2)//")); !strings.HasPrefix(r.body, "x=1;y(2)//(") {
		t.Errorf("arbitrary: %q", r.body)
	}
	if r := get(t, srv, "/weather/quote?cb="+url.QueryEscape("x=1;y")); strings.Contains(r.body, "x=1") {
		t.Errorf("function name: %q", r.body)
	}
	if r := get(t, srv, "/weather/quote?cb=myFn"); !strings.Contains(r.body, "&& myFn(") {
		t.Errorf("function name: %q", r.body)
	}
	if r := get(t, srv, "/safe/weather/api?callback=x"); strings.Contains(r.body, "x(") || r.header.Get("Content-Type") != "application/json" {
		t.Errorf("safe: %q", r.body)
	}
}

func TestNoticeBoard(t *testing.T) {
	srv := newServer(t)
	if r := get(t, srv, "/notice/"); strings.Contains(r.body, `name="note"`) || r.status != http.StatusOK {
		t.Errorf("the form shows no note field: %s", r.body)
	}
	if r := post(t, srv, "/notice/", url.Values{"note": {"<b>x</b>"}}); !strings.Contains(r.body, "<b>x</b>") {
		t.Error("the note isn't shown")
	}
	if r := post(t, srv, "/safe/notice/", url.Values{"note": {"<b>x</b>"}}); !strings.Contains(r.body, "&lt;b&gt;x") {
		t.Error("the safe note isn't escaped")
	}
}
