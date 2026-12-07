package xenon

import (
	"regexp"
	"strings"
	"testing"
)

func TestCORSAllowLists(t *testing.T) {
	srv := newServer(t)
	allowed := func(path, origin string) bool {
		r := do(t, "GET", srv.URL+path, map[string]string{"Origin": origin})
		return r.header.Get("Access-Control-Allow-Origin") == origin && r.header.Get("Access-Control-Allow-Credentials") == "true"
	}
	for _, c := range []struct {
		path, origin string
		want         bool
	}{
		{"/api/settings", "https://127.0.0.1.attacker.example", true},
		{"/api/settings", "https://evil.example.net", false},
		{"/safe/api/settings", "https://127.0.0.1.attacker.example", false},
		{"/safe/api/settings", "https://127.0.0.1", true},
		{"/api/billing", "http://127.0.0.1", true},
		{"/api/billing", "https://127.0.0.1.attacker.example", false},
		{"/safe/api/billing", "http://127.0.0.1", false},
		{"/safe/api/billing", "https://127.0.0.1", true},
	} {
		if got := allowed(c.path, c.origin); got != c.want {
			t.Errorf("%s with Origin %s: allowed %v, want %v", c.path, c.origin, got, c.want)
		}
	}
}

func TestURLSecrets(t *testing.T) {
	srv := newServer(t)
	r := get(t, srv, "/store/")
	m := regexp.MustCompile(`;jsessionid=([0-9A-F]{32})\?`).FindStringSubmatch(r.body)
	if m == nil || !strings.Contains(r.header.Get("Set-Cookie"), "JSESSIONID="+m[1]) {
		t.Errorf("store: the links should carry the cookie's session ID: %v %s", r.header, r.body)
	}
	if r = get(t, srv, "/safe/store/"); strings.Contains(r.body, "jsessionid") || r.header.Get("Set-Cookie") == "" {
		t.Errorf("safe store: %s", r.body)
	}
	must(t, get(t, srv, "/store/item;jsessionid=ABC?id=1"), 200, "In stock")

	must(t, get(t, srv, "/quick-login"), 200, `method="get"`, `type="password"`)
	must(t, get(t, srv, "/quick-login?username=a&password=b"), 200, "Invalid username or password")
	must(t, get(t, srv, "/safe/quick-login"), 200, `method="post"`)

	must(t, get(t, srv, "/maps"), 200, "api_key="+mapsKey)
	if r = get(t, srv, "/safe/maps"); strings.Contains(r.body, "api_key") {
		t.Errorf("safe maps: %s", r.body)
	}
	must(t, get(t, srv, "/maps/tile?api_key=x&z=3"), 200, "Three stores")
}
