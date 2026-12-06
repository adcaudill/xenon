package xenon

import (
	"html"
	"net/http"
	"strings"
)

// A client-rendered notifications page whose script sends two POSTs on
// load with an X-CSRF-Token header from the page's meta tag: /notices/api/seen
// ignores the token and the header (scenario csrf-header-ignored), and
// /notices/api/pin requires the header but not its value
// (csrf-header-presence). The safe twin's API checks the header against
// the token bound to a cookie set with the page. Nothing is saved.

const noticesJS = `var t = document.querySelector("meta[name=csrf-token]").content;
var base = location.pathname.replace(/\/$/, "");
["/api/seen", "/api/pin"].forEach(function (p) {
  fetch(base + p, {method: "POST", headers: {"Content-Type": "application/json", "X-CSRF-Token": t},
    body: JSON.stringify({seen: true})});
});
document.getElementById("root").textContent = "No new notifications.";`

func (a *app) noticesPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	tok := a.csrf.issue(w)
	base := strings.TrimSuffix(r.URL.Path, "/")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<!doctype html><html><head><meta name="csrf-token" content="` + html.EscapeString(tok) + `">` + //nolint:gosec // the token is server-generated hex, escaped
		`<script src="` + base + `/app.js" defer></script></head><body><div id="root"></div>` +
		`<noscript>Enable JavaScript to see notifications.</noscript></body></html>`))
}

func noticesScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write([]byte(noticesJS))
}

func noticesOK(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func noticesDenied(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"error":"invalid CSRF token"}`))
}

func (a *app) csrfHeaderRoutes(mux *http.ServeMux) {
	for _, base := range []string{"/notices", "/safe/notices"} {
		mux.HandleFunc("GET "+base+"/{$}", a.noticesPage)
		mux.HandleFunc("GET "+base+"/app.js", noticesScript)
	}
	mux.HandleFunc("POST /notices/api/seen", func(w http.ResponseWriter, _ *http.Request) { noticesOK(w) })
	mux.HandleFunc("POST /notices/api/pin", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-CSRF-Token") == "" {
			noticesDenied(w)
			return
		}
		noticesOK(w)
	})
	checked := func(w http.ResponseWriter, r *http.Request) {
		r.Form = nil
		ck, err := r.Cookie(csrfCookie)
		a.csrf.mu.Lock()
		tok, ok := a.csrf.byForm[func() string {
			if err != nil {
				return ""
			}
			return ck.Value
		}()]
		a.csrf.mu.Unlock()
		if !ok || r.Header.Get("X-CSRF-Token") != tok {
			noticesDenied(w)
			return
		}
		noticesOK(w)
	}
	mux.HandleFunc("POST /safe/notices/api/seen", checked)
	mux.HandleFunc("POST /safe/notices/api/pin", checked)
}
