package xenon

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestCRLFAndHostHeader(t *testing.T) {
	srv := newServer(t)
	r := get(t, srv, "/lang?set="+url.QueryEscape("en\r\nX-Injected: yes"))
	if r.header.Get("X-Injected") != "yes" || r.header.Get("Content-Language") != "en" {
		t.Errorf("/lang headers: %v", r.header)
	}
	r = get(t, srv, "/safe/lang?set="+url.QueryEscape("en\r\nX-Injected: yes"))
	if r.header.Get("X-Injected") != "" {
		t.Errorf("/safe/lang headers: %v", r.header)
	}

	reflected := func(path, header string) bool {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if header == "Host" {
			req.Host = "evil.example.net"
		} else {
			req.Header.Set(header, "evil.example.net")
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return strings.Contains(string(b), "//evil.example.net/")
	}
	for _, header := range []string{"Host", "X-Forwarded-Host"} {
		if !reflected("/account/recover", header) {
			t.Errorf("%s not reflected on /account/recover", header)
		}
		if reflected("/safe/account/recover", header) {
			t.Errorf("%s reflected on /safe/account/recover", header)
		}
	}
}
