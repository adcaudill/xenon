package xenon

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Desynchronization, simulated. HTTP request smuggling (scenario
// smuggling-cl-te): xenon's
// plain HTTP listener plays a front end and the server behind it as
// test/labs/smuggling in yawast2 showed them, HAProxy 2.0.5 in legacy mode
// in front of gunicorn 19.9 (CVE-2019-18277). The front end doesn't read
// "Transfer-Encoding:" followed by a vertical tab or a form feed and
// "chunked" as chunked, and frames the request by Content-Length; the
// server behind it strips the whitespace and reads chunks. A body that the
// Content-Length ends in the middle of a chunk leaves the server waiting:
// the front end answers 504 when its timeout passes. Nothing is ever kept
// between requests or connections: the simulated server only waits.
//
// A pause-based desync (scenario desync-pause): see pause. The front end's
// own answers (scenario reverse-proxy-front): HAProxy's 400 page for headers
// over its limit, and X-Forwarded-For on what it forwards.
//
// Every other request goes to xenon unchanged. The simulation needs the
// raw bytes, so it is on the plain HTTP listener only: wrap it with
// DesyncListener.

// DesyncListener wraps l so that its connections play the front end and
// server above; wait is the front end's timeout (HAProxy's was 10s).
func DesyncListener(l net.Listener, wait time.Duration) net.Listener {
	return &desyncListener{Listener: l, wait: wait}
}

type desyncListener struct {
	net.Listener
	wait time.Duration
}

func (l *desyncListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &desyncConn{Conn: c, wait: l.wait}, nil
}

type desyncConn struct {
	net.Conn
	wait time.Duration
	r    io.Reader // what xenon reads, once the first request was looked at
}

// maxDesyncHead bounds the request head looked at.
const maxDesyncHead = 32 << 10

func (c *desyncConn) Read(p []byte) (int, error) {
	if c.r == nil {
		c.r = c.inspect()
	}
	return c.r.Read(p)
}

// inspect reads the first request's head. A request the simulated front
// end frames differently from the server is answered here, and xenon sees
// the connection end; any other is passed on as it came.
func (c *desyncConn) inspect() io.Reader {
	br := bufio.NewReader(c.Conn)
	var head bytes.Buffer
	ended := false
	for head.Len() < maxDesyncHead {
		line, err := br.ReadSlice('\n')
		head.Write(line)
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return io.MultiReader(bytes.NewReader(head.Bytes()), br)
		}
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			ended = true
			break
		}
	}
	// The front end's limit on a request's headers (scenario
	// reverse-proxy-front): HAProxy's own 400 page.
	if !ended {
		c.answer("400 Bad request", "<html><body><h1>400 Bad request</h1>\nYour browser sent an invalid request.\n</body></html>\n")
		return eofReader{}
	}
	lines := strings.Split(head.String(), "\r\n")
	// The front end adds X-Forwarded-For to what it forwards (HAProxy's
	// option forwardfor), which TRACE's echo shows.
	if strings.HasPrefix(lines[0], "TRACE ") {
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		h := head.Bytes()
		i := bytes.IndexByte(h, '\n') + 1
		fwd := append(append(append([]byte{}, h[:i]...), "X-Forwarded-For: "+host+"\r\n"...), h[i:]...)
		return io.MultiReader(bytes.NewReader(fwd), br)
	}
	cl, odd := -1, false
	for _, l := range lines[1:] {
		name, value, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		switch {
		case strings.EqualFold(name, "Content-Length"):
			if n, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && n >= 0 && n <= 1<<20 {
				cl = n
			}
		case strings.EqualFold(name, "Transfer-Encoding"):
			v := strings.TrimLeft(value, " ")
			odd = (strings.HasPrefix(v, "\x0b") || strings.HasPrefix(v, "\x0c")) &&
				strings.EqualFold(strings.Trim(v, " \t\x0b\x0c"), "chunked")
		}
	}
	if strings.HasPrefix(lines[0], "POST /robots.txt ") && cl > 0 && !odd {
		return c.pause(head.Bytes(), br, cl)
	}
	if !odd || cl < 0 {
		return io.MultiReader(bytes.NewReader(head.Bytes()), br)
	}
	// The front end reads Content-Length bytes and forwards them.
	_ = c.SetReadDeadline(time.Now().Add(c.wait))
	body := make([]byte, cl)
	if _, err := io.ReadFull(br, body); err != nil {
		return eofReader{}
	}
	if complete(body) {
		c.answer("200 OK", "OK\n")
	} else {
		time.Sleep(c.wait) // the server waits for the rest of the chunk
		c.answer("504 Gateway Time-out", "<html><body><h1>504 Gateway Time-out</h1>\nThe server didn't respond in time.\n</body></html>\n")
	}
	return eofReader{}
}

// pausedBody is how long the simulated front end waits for a POST's body
// to /robots.txt (Varnish's idle timeout was 5s).
var pausedBody = 2 * time.Second

// pause plays Varnish before 7.0.2 answering POSTs to /robots.txt itself
// (scenario desync-pause, CVE-2022-23959): a body that comes in time is
// passed on with the request (xenon answers 405); one that doesn't gets
// the front end's 405 when the wait is over, with the connection kept
// open, so what comes next is read as a new request.
func (c *desyncConn) pause(head []byte, br *bufio.Reader, cl int) io.Reader {
	_ = c.SetReadDeadline(time.Now().Add(pausedBody))
	body := make([]byte, cl)
	n, err := io.ReadFull(br, body)
	_ = c.SetReadDeadline(time.Time{})
	if err == nil {
		return io.MultiReader(bytes.NewReader(head), bytes.NewReader(body), br)
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		return eofReader{}
	}
	_ = n // the part of the body that came is dropped, as Varnish did
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(c.Conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Type: text/plain\r\nContent-Length: 19\r\n"+
		"Connection: keep-alive\r\n\r\nMethod Not Allowed\n")
	return br
}

func (c *desyncConn) answer(status, body string) {
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c.Conn, "HTTP/1.1 %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
}

// complete reports whether b holds a whole chunked body, as the server
// behind the front end reads it.
func complete(b []byte) bool {
	for {
		i := bytes.Index(b, []byte("\r\n"))
		if i < 0 {
			return false
		}
		n, err := strconv.ParseUint(strings.TrimSpace(string(b[:i])), 16, 31)
		if err != nil {
			return true // malformed: the server answers at once (400)
		}
		b = b[i+2:]
		if n == 0 {
			return true
		}
		if uint64(len(b)) < n+2 {
			return false
		}
		b = b[n+2:]
	}
}

type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }
