package xenon

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPrefsCookies(t *testing.T) {
	srv := httptest.NewTLSServer(New(Options{TimingDelay: 50 * time.Millisecond, MaxSleep: 300 * time.Millisecond}))
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // test server
	resp, err := client.Get(srv.URL + "/prefs")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	cookies := strings.Join(resp.Header.Values("Set-Cookie"), "\n")
	if !strings.Contains(cookies, "__Host-prefs=compact; Path=/prefs") || !strings.Contains(cookies, "remember_token=xenon-fake; Domain=127.0.0.1") {
		t.Errorf("cookies: %s", cookies)
	}
	if r := get(t, newServer(t), "/prefs"); len(r.header.Values("Set-Cookie")) != 0 {
		t.Errorf("cookies over HTTP: %v", r.header.Values("Set-Cookie"))
	}
}

func TestNewsCache(t *testing.T) {
	srv := newServer(t)
	fetch := func(path, forwarded string) (string, string) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if forwarded != "" {
			req.Header.Set("X-Forwarded-Host", forwarded)
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b), resp.Header.Get("X-Cache")
	}
	fetch("/news?v=1", "evil.example.net")
	if body, hit := fetch("/news?v=1", ""); hit != "HIT" || !strings.Contains(body, "//evil.example.net/") {
		t.Errorf("/news not poisoned: %s %s", hit, body)
	}
	fetch("/safe/news?v=1", "evil.example.net")
	if body, _ := fetch("/safe/news?v=1", ""); strings.Contains(body, "evil.example.net") {
		t.Errorf("/safe/news poisoned")
	}
}
