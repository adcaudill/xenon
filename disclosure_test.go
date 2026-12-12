package xenon

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
)

func TestDisclosureScenarios(t *testing.T) {
	srv := newServer(t)
	if r := get(t, srv, "/backoffice/"); r.status != http.StatusFound || !strings.Contains(r.body, "Open Orders") ||
		!strings.HasPrefix(r.header.Get("Location"), "/login") {
		t.Errorf("backoffice: %d %q", r.status, r.header.Get("Location"))
	}
	if r := get(t, srv, "/safe/backoffice/"); r.status != http.StatusFound || strings.Contains(r.body, "Open Orders") {
		t.Errorf("safe backoffice: %d %q", r.status, r.body)
	}
	if r := get(t, srv, "/analytics/"); !strings.Contains(r.body, `name="query"`) || !strings.Contains(r.body, "SELECT region, SUM(total) FROM orders") {
		t.Errorf("analytics: %q", r.body)
	}
	if r := get(t, srv, "/analytics/run?query="+url.QueryEscape(analyticsReports["month"].sql)); r.status != http.StatusOK {
		t.Errorf("analytics run: %d", r.status)
	}
	if r := get(t, srv, "/analytics/run?query="+url.QueryEscape("SELECT * FROM users")); !strings.Contains(r.body, "Report not found") {
		t.Errorf("analytics runs other SQL: %q", r.body)
	}
	if r := get(t, srv, "/safe/analytics/"); strings.Contains(r.body, "SELECT") {
		t.Errorf("safe analytics: %q", r.body)
	}

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.PostForm(srv.URL+"/login", url.Values{"username": {"admin"}, "password": {"admin123"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	body := func(path string) string {
		resp, err := c.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				return b.String()
			}
		}
	}
	if b := body("/members/account"); !strings.Contains(b, `value="admin123"`) {
		t.Errorf("account: %q", b)
	}
	if b := body("/safe/members/account"); strings.Contains(b, "admin123") {
		t.Errorf("safe account: %q", b)
	}
	if b := body("/backoffice/"); !strings.Contains(b, "Open Orders") {
		t.Errorf("signed-in backoffice: %q", b)
	}
}
