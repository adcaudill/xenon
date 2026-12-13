package xenon

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestProxyScenarios(t *testing.T) {
	var mu sync.Mutex
	var looked []string
	srv := httptest.NewServer(New(Options{Proxy: true, Lookup: func(h string) { mu.Lock(); looked = append(looked, h); mu.Unlock() }}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	raw := func(req string) string {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, req)
		b, _ := io.ReadAll(bufio.NewReader(conn))
		return string(b)
	}
	if b := raw("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); !strings.Contains(b, "Example Domain") {
		t.Errorf("absolute URL: %s", b)
	}
	if b := raw("GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nConnection: close\r\n\r\n"); !strings.Contains(b, "ami-launch-index") {
		t.Errorf("metadata: %s", b)
	}
	if b := raw("GET http://elsewhere.test/ HTTP/1.1\r\nHost: elsewhere.test\r\nConnection: close\r\n\r\n"); !strings.Contains(b, "502") {
		t.Errorf("another host: %s", b)
	}
	if b := raw("CONNECT info.cern.ch:80 HTTP/1.1\r\nHost: info.cern.ch:80\r\n\r\nGET / HTTP/1.1\r\nHost: info.cern.ch\r\nConnection: close\r\n\r\n"); !strings.Contains(b, "200 Connection established") || !strings.Contains(b, "first website") {
		t.Errorf("CONNECT: %s", b)
	}
	get := func(path string, hdr map[string]string, host string) string {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		if host != "" {
			req.Host = host
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if b := get("/", nil, "example.com"); !strings.Contains(b, "Example Domain") {
		t.Errorf("Host routing: %s", b)
	}
	if b := get("/", nil, ""); strings.Contains(b, "Example Domain") {
		t.Error("own host routed")
	}
	// Off by default.
	off := httptest.NewServer(New(Options{}))
	defer off.Close()
	if resp, err := http.Get(off.URL + "/"); err == nil {
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if strings.Contains(string(b), "Example Domain") {
			t.Error("proxy scenarios without Options.Proxy")
		}
	}
	get("/legacy/rates", map[string]string{"Proxy": "http://proxy.oob.test/"}, "")
	get("/safe/legacy/rates", map[string]string{"Proxy": "http://safe-proxy.oob.test/"}, "")
	get("/blog/", map[string]string{"Referer": "http://ref.oob.test/"}, "")
	get("/safe/blog/", map[string]string{"Referer": "http://safe-ref.oob.test/"}, "")
	mu.Lock()
	defer mu.Unlock()
	if got := strings.Join(looked, ","); got != "elsewhere.test,proxy.oob.test,ref.oob.test" {
		t.Errorf("lookups: %s", got)
	}
}
