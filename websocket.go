package xenon

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6455's handshake uses SHA-1
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Cross-site WebSocket hijacking, simulated. Each page sets a session
// cookie of its own and opens a WebSocket that knows the visitor by it:
//
//   - /support/ (scenario cswsh-support-chat): the support chat's socket
//     checks no origin, so any site's page can read a visitor's chat
//     history. Its twin, /safe/support/, refuses other origins with 403.
//   - /notifications/ (cswsh-notifications-prefix): the socket checks the
//     origin with a prefix match (the site's scheme and host name), so
//     https://<host>.attacker.example gets through. Its twin checks the
//     origin after switching protocols, and closes with 1008: refused, but
//     only after a 101.
//   - /board/ (cswsh-board-lax): no origin check, but the session cookie
//     is SameSite=Lax, so browsers send it only from the site's own
//     subdomains.
//   - /ticker/ (websocket-origin-not-checked): a public price feed any
//     origin may open, with no session: nothing to take, but nothing
//     checked either.
//
// Nothing a socket sends is real, and none of them accepts anything from
// the client but its close.

// wsSession names a page's session cookie, and the greeting its socket
// sends to a visitor with one.
type wsSession struct {
	cookie, sameSite, greeting string
}

var (
	supportSession = wsSession{cookie: "support_session",
		greeting: `{"type":"history","agent":"Dana","messages":[{"from":"visitor","text":"My order 4411 hasn't arrived"},{"from":"agent","text":"I've reshipped it to 12 Example Street"}]}`}
	notifySession = wsSession{cookie: "notify_session",
		greeting: `{"type":"notifications","items":[{"text":"Your statement is ready"},{"text":"New sign-in from Firefox"}]}`}
	boardSession = wsSession{cookie: "board_session", sameSite: "Lax",
		greeting: `{"type":"board","member":"jordan","pinned":["Q3 roadmap (draft)"]}`}
)

// lax is s with its cookie SameSite=Lax, for the safe twins: their
// sockets check the origin, and their cookies are set correctly too.
func (s wsSession) lax() wsSession {
	s.sameSite = "Lax"
	return s
}

func websocketRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /support/{$}", wsPage("Support Chat", "/support/live", supportSession))
	mux.HandleFunc("GET /support/live", wsSocket(supportSession, "none"))
	mux.HandleFunc("GET /safe/support/{$}", wsPage("Support Chat (safe)", "/safe/support/live", supportSession.lax()))
	mux.HandleFunc("GET /safe/support/live", wsSocket(supportSession, "exact"))
	mux.HandleFunc("GET /notifications/{$}", wsPage("Notifications", "/notifications/live", notifySession))
	mux.HandleFunc("GET /notifications/live", wsSocket(notifySession, "prefix"))
	mux.HandleFunc("GET /safe/notifications/{$}", wsPage("Notifications (safe)", "/safe/notifications/live", notifySession.lax()))
	mux.HandleFunc("GET /safe/notifications/live", wsSocket(notifySession, "after"))
	mux.HandleFunc("GET /board/{$}", wsPage("Team Board", "/board/live", boardSession))
	mux.HandleFunc("GET /board/live", wsSocket(boardSession, "none"))
	mux.HandleFunc("GET /ticker/{$}", wsPage("Price Ticker", "/ticker/live", wsSession{}))
	mux.HandleFunc("GET /ticker/live", wsSocket(wsSession{}, "none"))
}

// wsPage is a page that sets the session cookie (when s has one) and opens
// the socket at path.
func wsPage(title, path string, s wsSession) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cookie != "" {
			if c, err := r.Cookie(s.cookie); err != nil || c.Value == "" {
				b := make([]byte, 12)
				_, _ = rand.Read(b)
				http.SetCookie(w, &http.Cookie{ //nolint:gosec // the scenarios' cookies lack SameSite on purpose
					Name: s.cookie, Value: hex.EncodeToString(b), Path: "/", HttpOnly: true, Secure: r.TLS != nil,
					SameSite: map[string]http.SameSite{"Lax": http.SameSiteLaxMode}[s.sameSite]})
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1><ul id="feed"></ul>
<script>
const sock = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "`+path+`");
sock.onmessage = (e) => { const li = document.createElement("li"); li.textContent = e.data; document.getElementById("feed").appendChild(li); };
</script>`)
	}
}

// wsSocket is a socket that checks the origin as check says: "none",
// "exact" (refused with 403), "prefix" (startsWith the site's scheme and
// host name), or "after" (a 101, then close 1008 for another origin).
func wsSocket(s wsSession, check string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		site := scheme + "://" + r.Host
		origin := r.Header.Get("Origin")
		foreign := origin != "" && origin != site
		switch check {
		case "exact":
			if foreign {
				http.Error(w, "origin not allowed", http.StatusForbidden)
				return
			}
		case "prefix":
			host, _, err := net.SplitHostPort(r.Host)
			if err != nil {
				host = r.Host
			}
			if origin != "" && !strings.HasPrefix(origin, scheme+"://"+host) {
				http.Error(w, "origin not allowed", http.StatusForbidden)
				return
			}
		}
		c := wsUpgrade(w, r)
		if c == nil {
			return
		}
		defer c.close()
		if check == "after" && foreign {
			c.closeWith(1008, "origin not allowed")
			return
		}
		switch {
		case s.cookie == "":
			_ = c.send(fmt.Sprintf(`{"type":"tick","symbol":"XNN","price":%d.%02d}`, 40+time.Now().Second()%5, time.Now().Nanosecond()%100))
		case hasCookie(r, s.cookie):
			_ = c.send(s.greeting)
		default:
			_ = c.send(`{"type":"error","error":"no session"}`)
			c.closeWith(4401, "unauthorized")
			return
		}
		c.drain()
	}
}

func hasCookie(r *http.Request, name string) bool {
	c, err := r.Cookie(name)
	return err == nil && c.Value != ""
}

// wsConn is the server side of a WebSocket (RFC 6455), as much as the
// scenarios need.
type wsConn struct {
	conn net.Conn
	br   *bufio.Reader
}

func wsUpgrade(w http.ResponseWriter, r *http.Request) *wsConn {
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" || r.Header.Get("Sec-WebSocket-Version") != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "Upgrade Required: this is a WebSocket", http.StatusUpgradeRequired)
		return nil
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, "can't upgrade", http.StatusInternalServerError)
		return nil
	}
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC11B65")) //nolint:gosec // as RFC 6455 says
	_, err = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		base64.StdEncoding.EncodeToString(h[:]) + "\r\n\r\n"))
	if err != nil {
		_ = conn.Close()
		return nil
	}
	return &wsConn{conn: conn, br: brw.Reader}
}

func (c *wsConn) frame(op byte, p []byte) error {
	hdr := []byte{0x80 | op}
	switch n := len(p); {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 0xffff:
		hdr = binary.BigEndian.AppendUint16(append(hdr, 126), uint16(n))
	default:
		hdr = append(hdr, 127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := c.conn.Write(append(hdr, p...))
	return err
}

func (c *wsConn) send(text string) error { return c.frame(0x1, []byte(text)) }

func (c *wsConn) closeWith(code uint16, reason string) {
	_ = c.frame(0x8, append(binary.BigEndian.AppendUint16(nil, code), reason...))
}

func (c *wsConn) close() { _ = c.conn.Close() }

// drain reads frames, answering pings and ignoring messages, until the
// client closes or a minute passes.
func (c *wsConn) drain() {
	_ = c.conn.SetReadDeadline(time.Now().Add(time.Minute))
	for {
		var h [2]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return
		}
		op, n := h[0]&0x0f, uint64(h[1]&0x7f)
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				return
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		if n > 1<<16 {
			return
		}
		var mask [4]byte
		if h[1]&0x80 != 0 {
			if _, err := io.ReadFull(c.br, mask[:]); err != nil {
				return
			}
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(c.br, p); err != nil {
			return
		}
		for i := range p {
			p[i] ^= mask[i%4]
		}
		switch op {
		case 0x8:
			_ = c.frame(0x8, p)
			return
		case 0x9:
			_ = c.frame(0xA, p)
		}
	}
}
