package xenon

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDesyncListener(t *testing.T) {
	srv := httptest.NewUnstartedServer(New(Options{}))
	srv.Listener = DesyncListener(srv.Listener, 300*time.Millisecond)
	srv.Start()
	t.Cleanup(srv.Close)
	addr := strings.TrimPrefix(srv.URL, "http://")
	send := func(te string, cl int, body string) (int, time.Duration) {
		t.Helper()
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		start := time.Now()
		_, _ = c.Write([]byte("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " + strconv.Itoa(cl) + "\r\n" + te + "\r\nConnection: close\r\n\r\n" + body))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode, time.Since(start)
	}
	for _, tt := range []struct {
		name, te, body string
		cl, status     int
		slow           bool
	}{
		{"CL.TE probe, vertical tab", "Transfer-Encoding:\x0bchunked", "1\r\nA\r\nX", 4, 504, true},
		{"CL.TE probe, form feed", "Transfer-Encoding:\x0cchunked", "1\r\nA\r\nX", 4, 504, true},
		{"control", "Transfer-Encoding:\x0bchunked", "0\r\n\r\n", 5, 200, false},
		{"CL.TE probe, plain", "Transfer-Encoding: chunked", "1\r\nA\r\nX", 4, 0, false},
		{"TE.CL probe, plain", "Transfer-Encoding: chunked", "0\r\n\r\nX", 6, 0, false},
	} {
		status, took := send(tt.te, tt.cl, tt.body)
		if (tt.status != 0 && status != tt.status) || (took >= 300*time.Millisecond) != tt.slow {
			t.Errorf("%s: %d after %v", tt.name, status, took)
		}
	}
	// Ordinary requests reach xenon.
	if r := get(t, srv, "/robots.txt"); r.status != 200 {
		t.Errorf("robots.txt: %d", r.status)
	}
}
