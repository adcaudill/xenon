package xenon

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// wsDial opens a WebSocket to path with origin and cookie, and returns the
// status, and the first message (or "close <code>") when it switched.
func wsDial(t *testing.T, base, path, origin, cookie string) (int, string) {
	t.Helper()
	u, _ := url.Parse(base)
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	req := "GET " + path + " HTTP/1.1\r\nHost: " + u.Host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " +
		base64.StdEncoding.EncodeToString(key) + "\r\n"
	if origin != "" {
		req += "Origin: " + origin + "\r\n"
	}
	if cookie != "" {
		req += "Cookie: " + cookie + "\r\n"
	}
	if _, err := conn.Write([]byte(req + "\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return resp.StatusCode, ""
	}
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		t.Fatal(err)
	}
	p := make([]byte, h[1]&0x7f)
	if _, err := io.ReadFull(br, p); err != nil {
		t.Fatal(err)
	}
	if h[0]&0x0f == 0x8 {
		return resp.StatusCode, "close " + strconv.Itoa(int(binary.BigEndian.Uint16(p)))
	}
	return resp.StatusCode, string(p)
}

func TestWebSockets(t *testing.T) {
	srv := newServer(t)
	site := srv.URL
	evil := "http://attacker.example"
	host := strings.Split(strings.TrimPrefix(srv.URL, "http://"), ":")[0]
	lookalike := "http://" + host + ".attacker.example"

	r := get(t, srv, "/support/")
	if !strings.Contains(r.header.Get("Set-Cookie"), "support_session=") || strings.Contains(r.header.Get("Set-Cookie"), "SameSite") ||
		!strings.Contains(r.body, `"/support/live"`) {
		t.Fatalf("support page: %v %s", r.header, r.body)
	}
	if !strings.Contains(get(t, srv, "/board/").header.Get("Set-Cookie"), "SameSite=Lax") {
		t.Error("board cookie isn't SameSite=Lax")
	}
	tests := []struct {
		path, origin, cookie string
		status               int
		first                string
	}{
		{"/support/live", evil, "support_session=abc", 101, `"agent":"Dana"`},
		{"/support/live", evil, "", 101, `"error":"no session"`},
		{"/safe/support/live", evil, "support_session=abc", 403, ""},
		{"/safe/support/live", site, "support_session=abc", 101, `"agent":"Dana"`},
		{"/notifications/live", evil, "notify_session=abc", 403, ""},
		{"/notifications/live", lookalike, "notify_session=abc", 101, `"type":"notifications"`},
		{"/safe/notifications/live", lookalike, "notify_session=abc", 101, "close 1008"},
		{"/safe/notifications/live", site, "notify_session=abc", 101, `"type":"notifications"`},
		{"/board/live", evil, "board_session=abc", 101, `"member":"jordan"`},
		{"/ticker/live", evil, "", 101, `"type":"tick"`},
		{"/ticker/live", "null", "", 101, `"type":"tick"`},
	}
	for _, tt := range tests {
		status, first := wsDial(t, site, tt.path, tt.origin, tt.cookie)
		if status != tt.status || !strings.Contains(first, tt.first) {
			t.Errorf("%s from %s (cookie %q): %d %q, want %d %q", tt.path, tt.origin, tt.cookie, status, first, tt.status, tt.first)
		}
	}
	if r := get(t, srv, "/support/live"); r.status != http.StatusUpgradeRequired {
		t.Errorf("plain GET: %d", r.status)
	}
}

func TestWSAcceptKnownAnswer(t *testing.T) {
	// RFC 6455, section 1.3: browsers refuse any other answer.
	srv := newServer(t)
	u, _ := url.Parse(srv.URL)
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET /ticker/live HTTP/1.1\r\nHost: " + u.Host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Errorf("Sec-WebSocket-Accept %q", got)
	}
}
