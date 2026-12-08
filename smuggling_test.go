package xenon

import (
	"bufio"
	"io"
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

func TestDesyncListenerPause(t *testing.T) {
	old := pausedBody
	pausedBody = 300 * time.Millisecond
	t.Cleanup(func() { pausedBody = old })
	srv := httptest.NewUnstartedServer(New(Options{}))
	srv.Listener = DesyncListener(srv.Listener, time.Second)
	srv.Start()
	t.Cleanup(srv.Close)
	c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	_, _ = c.Write([]byte("POST /robots.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 40\r\n\r\n"))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 405 || resp.Close || time.Since(start) < 300*time.Millisecond {
		t.Fatalf("paused: %v %+v", err, resp)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	// What comes next is a new request.
	_, _ = c.Write([]byte("GET /yw-nothing-here HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	resp, err = http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 404 {
		t.Fatalf("smuggled: %v %+v", err, resp)
	}
	_ = resp.Body.Close()
	// A body that comes in time is read with the request.
	c2, _ := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c2.Write([]byte("POST /robots.txt HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc"))
	resp, err = http.ReadResponse(bufio.NewReader(c2), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("in time: %d", resp.StatusCode)
	}
}

func TestDesyncListenerFront(t *testing.T) {
	srv := httptest.NewUnstartedServer(New(Options{}))
	srv.Listener = DesyncListener(srv.Listener, time.Second)
	srv.Start()
	t.Cleanup(srv.Close)
	send := func(req string) (int, string) {
		t.Helper()
		c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write([]byte(req))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	status, body := send("GET / HTTP/1.1\r\nHost: x\r\nX-Pad: " + strings.Repeat("a", 40000) + "\r\nConnection: close\r\n\r\n")
	if status != 400 || !strings.Contains(body, "Your browser sent an invalid request.") {
		t.Errorf("over-long header: %d %q", status, body)
	}
	status, body = send("TRACE / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if status != 200 || !strings.Contains(body, "X-Forwarded-For: 127.0.0.1") {
		t.Errorf("TRACE: %d %q", status, body)
	}
}
