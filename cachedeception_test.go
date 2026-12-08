package xenon

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// rawGet requests rawPath as written, with cookie ("" for none).
func rawGet(t *testing.T, base, rawPath, cookie string) (int, http.Header, string) {
	t.Helper()
	u, _ := url.Parse(base)
	req, _ := http.NewRequest(http.MethodGet, base, nil)
	p, q, _ := strings.Cut(rawPath, "?")
	req.URL = &url.URL{Scheme: u.Scheme, Host: u.Host, Opaque: p, RawQuery: q}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func TestCacheDeception(t *testing.T) {
	srv := newServer(t)
	const visitor = "member-abcdef"
	tests := []struct {
		name, path, cookie string
		cached             bool // the visitor's page, then served without the cookie
	}{
		{"matrix delimiter", "/wallet/balance;yw1.css", "wallet_session=abcdef123456", true},
		{"matrix delimiter, no-store honored", "/safe/wallet/balance;yw2.css", "wallet_session=abcdef123456", false},
		{"PATH_INFO", "/billing/statement.php/yw3.css", "billing_session=abcdef123456", true},
		{"format", "/rewards/summary.css?ywcb=4", "rewards_session=abcdef123456", true},
		{"normalization", "/media/yw5/..%2f..%2fdocuments/inbox", "docs_session=abcdef123456", true},
		{"normalization, Vary: Cookie", "/media/yw6/..%2f..%2fsafe/documents/inbox", "docs_session=abcdef123456", false},
	}
	for _, tt := range tests {
		status, _, body := rawGet(t, srv.URL, tt.path, tt.cookie)
		if status != 200 || !strings.Contains(body, visitor) {
			t.Errorf("%s: the visitor got %d", tt.name, status)
			continue
		}
		_, h, body := rawGet(t, srv.URL, tt.path, "")
		if got := strings.Contains(body, visitor); got != tt.cached {
			t.Errorf("%s: served to anyone %v (X-Cache %q), want %v", tt.name, got, h.Get("X-Cache"), tt.cached)
		}
	}
	for _, p := range []string{"/safe/billing/statement.php/yw7.css", "/safe/rewards/summary.css"} {
		if status, _, _ := rawGet(t, srv.URL, p, "billing_session=abcdef123456; rewards_session=abcdef123456"); status == 200 {
			t.Errorf("%s: %d", p, status)
		}
	}
	if status, _, _ := rawGet(t, srv.URL, "/media/yw9/..%2f..%2fshop/basket", "basket=x"); status != 404 {
		t.Errorf("resolved outside the documents: %d", status)
	}
	// Only the sections' own static files and pages are cached.
	_, h, _ := rawGet(t, srv.URL, "/rewards/app.css?ywcb=8", "")
	_, h2, _ := rawGet(t, srv.URL, "/rewards/app.css?ywcb=8", "")
	if h.Get("X-Cache") != "MISS" || h2.Get("X-Cache") != "HIT" {
		t.Errorf("app.css: %q then %q", h.Get("X-Cache"), h2.Get("X-Cache"))
	}
	if _, h, _ := rawGet(t, srv.URL, "/static/js/checkout.js", ""); h.Get("X-Cache") != "" {
		t.Error("the rest of the site is cached")
	}
	if status, _, body := rawGet(t, srv.URL, "/wallet/", ""); status != 200 || !strings.Contains(body, `href="/wallet/balance"`) {
		t.Errorf("wallet index: %d", status)
	}
}
