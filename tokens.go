package xenon

import (
	"crypto/md5" //nolint:gosec // a deliberately predictable token (scenario session-token-generate)
	"crypto/rand"
	"encoding/hex"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Predictable session tokens, JSONP, and a parameter no form shows.

var arcadeVisitors atomic.Int64

// arcade gives each new visitor a session ID that counts visitors
// (scenario session-token-visitor).
func (a *app) arcade(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie("arcade_sid"); err != nil {
		sid := strconv.FormatInt(1000+arcadeVisitors.Add(1), 10)
		http.SetCookie(w, &http.Cookie{Name: "arcade_sid", Value: sid, Path: "/arcade/", HttpOnly: true, SameSite: http.SameSiteLaxMode}) //nolint:gosec // a test site over HTTP
	}
	render(w, http.StatusOK, "Xenon Arcade", backLink+"<h1>Arcade</h1><p>Welcome! Your high scores are kept for this visit.</p>")
}

const kioskForm = `<h1>Kiosk</h1>
<p>Start a kiosk session to print your boarding pass.</p>
<form method="post" action="%s"><input type="submit" value="Generate" /></form>`

// kiosk issues a session token that is the MD5 hash of the time, from a
// form with nothing to fill in (scenario session-token-generate); the
// safe twin's is random.
func (a *app) kiosk(safe bool) http.HandlerFunc {
	action := "/kiosk/"
	if safe {
		action = "/safe/kiosk/"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var v string
			if safe {
				b := make([]byte, 20)
				_, _ = rand.Read(b)
				v = hex.EncodeToString(b)
			} else {
				sum := md5.Sum([]byte(strconv.FormatInt(time.Now().Unix(), 10))) //nolint:gosec // deliberately predictable
				v = hex.EncodeToString(sum[:])
			}
			http.SetCookie(w, &http.Cookie{Name: "kioskSession", Value: v, Path: action, HttpOnly: true, SameSite: http.SameSiteLaxMode}) //nolint:gosec // a test site over HTTP
		}
		render(w, http.StatusOK, "Xenon Kiosk", backLink+strings.Replace(kioskForm, "%s", action, 1))
	}
}

// weatherPage shows a forecast its script loads by JSONP, under a policy
// that allows the site's own scripts (scenarios jsonp-arbitrary and
// jsonp-function-name); the safe twin's endpoint answers JSON.
func (a *app) weatherPage(safe bool) http.HandlerFunc {
	prefix := "/weather/"
	if safe {
		prefix = "/safe/weather/"
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Security-Policy", "script-src 'self'")
		render(w, http.StatusOK, "Xenon Weather", backLink+`<h1>Weather</h1><p id="forecast"></p><p id="quote"></p>
<script src="`+prefix+`forecast.js"></script>`)
	}
}

// weatherScript builds the JSONP URLs, relative to the page.
func weatherScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/javascript")
	_, _ = w.Write([]byte(`function showForecast(d) { document.getElementById("forecast").textContent = d.summary; }
function showQuote(d) { document.getElementById("quote").textContent = d.text; }
for (const src of ["api?callback=showForecast", "quote?cb=showQuote"]) {
  const s = document.createElement("script"); s.src = src; document.body.appendChild(s);
}
`))
}

var functionName = regexp.MustCompile(`^[A-Za-z_$][\w.$]{0,63}$`)

// weatherAPI writes the callback back as sent (scenario jsonp-arbitrary);
// the safe twin answers JSON whatever it's sent.
func weatherAPI(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body := `{"summary":"Sunny, 21C"}`
		if safe {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write([]byte(body))
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(r.URL.Query().Get("callback") + "(" + body + ");")) //nolint:gosec // deliberately vulnerable (scenario jsonp-arbitrary)
	}
}

// weatherQuote takes a function name only (scenario jsonp-function-name).
func weatherQuote(w http.ResponseWriter, r *http.Request) {
	cb := r.URL.Query().Get("cb")
	if !functionName.MatchString(cb) {
		cb = "showQuote"
	}
	w.Header().Set("Content-Type", "application/javascript")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte("/**/ typeof " + cb + " === 'function' && " + cb + `({"text":"Red sky at night"});`)) //nolint:gosec // a function name only (checked above)
}

// noticeBoard previews a notice: its form has no field, but the page
// shows the note it's sent (scenario hidden-param-xss); the safe twin
// escapes it.
func (a *app) noticeBoard(safe bool) http.HandlerFunc {
	action := "/notice/"
	if safe {
		action = "/safe/notice/"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		body := backLink + `<h1>Notice Board</h1>
<form method="post" action="` + action + `"><input type="submit" value="Preview today's notice" /></form>`
		if note := r.PostFormValue("note"); note != "" {
			if safe {
				note = html.EscapeString(note)
			}
			body += "<div class='notice'>" + note + "</div>"
		}
		render(w, http.StatusOK, "Xenon Notice Board", body)
	}
}
