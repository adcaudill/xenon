package xenon

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestSiteAdmin(t *testing.T) {
	srv := httptest.NewServer(New(Options{}))
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	body := func(method, path string, form url.Values) string {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return string(b)
	}
	body("POST", "/login", url.Values{"username": {"admin"}, "password": {"admin123"}})
	if b := body("GET", "/members/site-admin/", nil); !strings.Contains(b, "action=activate") || !strings.Contains(b, `name="siteurl"`) {
		t.Fatalf("page: %s", b)
	}
	if b := body("GET", "/__xenon/changes", nil); strings.TrimSpace(b) != "[]" {
		t.Errorf("changes before: %s", b)
	}
	body("POST", "/members/site-admin/notice", url.Values{"notice": {"<b>hi</b>"}})
	if b := body("GET", "/members/site-admin/", nil); !strings.Contains(b, "&lt;b&gt;hi") {
		t.Errorf("notice: %s", b)
	}
	if b := body("GET", "/__xenon/changes", nil); strings.TrimSpace(b) != "[]" {
		t.Errorf("a notice is a change: %s", b)
	}
	body("GET", "/members/site-admin/extensions?action=activate&ext=gallery&_wpnonce="+siteAdminNonce, nil)
	body("POST", "/members/site-admin/options", url.Values{"option_page": {"general"}, "siteurl": {"http://x"}})
	if b := body("GET", "/__xenon/changes", nil); !strings.Contains(b, "GET extensions activate gallery") || !strings.Contains(b, "POST settings") {
		t.Errorf("changes: %s", b)
	}
}
