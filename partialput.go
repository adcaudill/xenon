package xenon

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"html"
	"io"
	"net/http"
	"strings"
	"sync"
)

// Tomcat's partial PUT session deserialization (CVE-2025-24813),
// simulated. The /cart/ application is a Tomcat with writes enabled on
// the default servlet and sessions stored in files: a partial PUT
// (Content-Range) to /cart/x/session writes its body to ".x.session" in
// the work directory, where the session store looks, and fails (409: /x/
// doesn't exist); a request whose session ID is ".x" then loads that file
// as its session. Nothing is deserialized here: a "file" is loaded when it
// starts as Java serialization does and holds the ID, as the scanners'
// inert sessions do, so a gadget does nothing. The safe twin is a fixed
// Tomcat, whose temporary file has a random name.

// maxSessionFiles bounds the files kept.
const maxSessionFiles = 200

type sessionFiles struct {
	mu    sync.Mutex
	files map[string][]byte
}

var cartSessions = sessionFiles{files: map[string][]byte{}}

func newSessionID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return strings.ToUpper(hex.EncodeToString(b))
}

func (a *app) cart(safe bool) http.HandlerFunc {
	base := "/cart"
	if safe {
		base = "/safe/cart"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
			if !safe && r.Header.Get("Content-Range") != "" {
				// Each application has its own work directory.
				name := base + " " + strings.ReplaceAll(strings.TrimPrefix(r.URL.Path, base), "/", ".")
				cartSessions.mu.Lock()
				if len(cartSessions.files) < maxSessionFiles {
					cartSessions.files[name] = body
				}
				cartSessions.mu.Unlock()
			}
			tomcatError(w, http.StatusConflict, "Conflict", "The request could not be completed due to a conflict "+
				"with the current state of the target resource.")
			return
		}
		if r.URL.Path != base+"/" {
			tomcatError(w, http.StatusNotFound, "Not Found", "The requested resource ["+html.EscapeString(r.URL.Path)+"] is not available")
			return
		}
		loaded := false
		if c, err := r.Cookie("JSESSIONID"); err == nil {
			cartSessions.mu.Lock()
			data, ok := cartSessions.files[base+" "+c.Value+".session"]
			cartSessions.mu.Unlock()
			loaded = ok && bytes.HasPrefix(data, []byte{0xac, 0xed, 0x00, 0x05}) && bytes.Contains(data, []byte(c.Value))
		}
		if !loaded {
			http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: newSessionID(), Path: base, Secure: true,
				HttpOnly: true, SameSite: http.SameSiteLaxMode})
		}
		w.Header().Set("Cache-Control", "no-store")
		title := "Cart"
		if safe {
			title = "Cart (safe)"
		}
		render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1><p>Items in your cart: 0</p>`)
	}
}
