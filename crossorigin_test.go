package xenon

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestCrossOriginAndCookieScenarios(t *testing.T) {
	srv := newServer(t)
	r := get(t, srv, "/reports/embedded")
	if r.header.Get("Cross-Origin-Opener-Policy") != "same-site" || r.header.Get("Cross-Origin-Resource-Policy") != "same-host" {
		t.Errorf("/reports/embedded: %v", r.header)
	}
	r = get(t, srv, "/safe/reports/embedded")
	if r.header.Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Errorf("/safe/reports/embedded: %v", r.header)
	}
	if n := len(get(t, srv, "/preferences").header.Values("Set-Cookie")); n != 2 {
		t.Errorf("/preferences sets %d cookies, want 2", n)
	}
	if n := len(get(t, srv, "/safe/preferences").header.Values("Set-Cookie")); n != 1 {
		t.Errorf("/safe/preferences sets %d cookies, want 1", n)
	}
	c := get(t, srv, "/remember").header.Get("Set-Cookie")
	v, _, _ := strings.Cut(strings.TrimPrefix(c, "remember_password="), ";")
	if b, err := base64.StdEncoding.DecodeString(v); err != nil || string(b) != "guest:"+fakeRememberPassword {
		t.Errorf("/remember cookie: %s", c)
	}
	if strings.Contains(get(t, srv, "/safe/remember").header.Get("Set-Cookie"), "password") {
		t.Error("/safe/remember keeps a password")
	}
	r = get(t, srv, "/reset/done?token=x")
	if r.header.Get("Referrer-Policy") != "unsafe-url" || !strings.Contains(r.body, "https://help.example.net/") {
		t.Errorf("/reset/done: %v", r.header)
	}
	if get(t, srv, "/safe/reset/done?token=x").header.Get("Referrer-Policy") != "strict-origin-when-cross-origin" {
		t.Error("/safe/reset/done policy")
	}
}
