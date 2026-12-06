package xenon

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestCSRFTokenForms(t *testing.T) {
	srv := newServer(t)
	tokenRe := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	post := func(path, token string, cookie string, send bool) int {
		form := url.Values{"email": {"a@example.com"}}
		if send {
			form.Set("csrf_token", token)
		}
		req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for _, c := range []struct {
		path                   string
		real, altered, removed int
	}{
		{"/prefs/email", 200, 200, 200},
		{"/prefs/alerts", 200, 403, 200},
		{"/safe/prefs/email", 200, 403, 403},
	} {
		r := get(t, srv, c.path)
		m := tokenRe.FindStringSubmatch(r.body)
		if m == nil {
			t.Fatalf("%s: no token", c.path)
		}
		cookie := strings.Split(r.header.Get("Set-Cookie"), ";")[0]
		if got := post(c.path, m[1], cookie, true); got != c.real {
			t.Errorf("%s real: %d", c.path, got)
		}
		if got := post(c.path, "x"+m[1][1:], cookie, true); got != c.altered {
			t.Errorf("%s altered: %d", c.path, got)
		}
		if got := post(c.path, "", cookie, false); got != c.removed {
			t.Errorf("%s removed: %d", c.path, got)
		}
	}
}
