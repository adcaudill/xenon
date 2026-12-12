package xenon

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
)

func TestAccessScenarios(t *testing.T) {
	srv := newServer(t)
	if r := get(t, srv, "/crew"); r.status != http.StatusForbidden {
		t.Errorf("/crew: %d", r.status)
	}
	if r := get(t, srv, "/crew/"); r.status != http.StatusOK || !strings.Contains(r.body, "Crew room") {
		t.Errorf("/crew/: %d", r.status)
	}
	for _, p := range []string{"/safe/crew", "/safe/crew/", "/safe/CREW/"} {
		if r := get(t, srv, p); r.status == http.StatusOK {
			t.Errorf("%s: %d", p, r.status)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/whoami", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(b), "198.51.100.7") {
		t.Error("whoami doesn't take X-Forwarded-For")
	}
	if r := get(t, srv, "/members/export"); r.status != http.StatusOK {
		t.Errorf("export without a session: %d", r.status)
	}
	if r := get(t, srv, "/members/orders/1001"); r.status != http.StatusFound {
		t.Errorf("an order without a session: %d", r.status)
	}

	member := func(user, pass string) func(string) (int, string) {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.PostForm(srv.URL+"/login", url.Values{"username": {user}, "password": {pass}})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return func(p string) (int, string) {
			resp, err := c.Get(srv.URL + p)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b)
		}
	}
	admin, test := member("admin", "admin123"), member("test@example.com", "test")
	if _, body := admin("/members/orders"); !strings.Contains(body, "/members/orders/1001") || strings.Contains(body, "2001") {
		t.Error("admin's order list")
	}
	if _, body := test("/members/orders"); strings.Contains(body, "1001") {
		t.Error("test's order list shows admin's order")
	}
	if st, _ := test("/members/orders/1001"); st != http.StatusOK {
		t.Errorf("idor: %d", st)
	}
	if st, _ := test("/safe/members/orders/1001"); st != http.StatusNotFound {
		t.Errorf("safe: %d", st)
	}
}
