package xenon

import (
	"fmt"
	"net/http"
	"sync"
)

// Forms that carry an anti-CSRF token the server doesn't check (scenario
// csrf-token-ignored), checks only when it's sent (csrf-token-optional),
// or binds to a cookie and checks (the safe twin). Submitting them saves
// nothing.

type csrfTokens struct {
	mu     sync.Mutex
	byForm map[string]string // form cookie -> token
}

const csrfCookie = "prefs_sid"

func (c *csrfTokens) issue(w http.ResponseWriter) string {
	sid, tok := sessionToken(), sessionToken()
	c.mu.Lock()
	c.byForm[sid] = tok
	c.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: sid, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return tok
}

func (c *csrfTokens) valid(r *http.Request) bool {
	ck, err := r.Cookie(csrfCookie)
	if err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	tok, ok := c.byForm[ck.Value]
	return ok && tok == r.PostFormValue("csrf_token")
}

func (a *app) tokenForm(action, title string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		tok := a.csrf.issue(w)
		render(w, http.StatusOK, title, backLink+fmt.Sprintf(`<h1>%s</h1><form method="post" action="%s" class="stacked">`+
			`<input type="hidden" name="csrf_token" value="%s"><label for="email">Email:</label>`+
			`<input type="email" id="email" name="email"><button type="submit">Save</button></form>`, title, action, tok))
	}
}

func saved(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	render(w, http.StatusOK, "Saved", backLink+"<p>Your preferences were saved.</p>")
}

func csrfRejected(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	render(w, http.StatusForbidden, "Forbidden", backLink+alertError("Forbidden:", "Invalid CSRF token."))
}

func (a *app) csrfTokenRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /prefs/email", a.tokenForm("/prefs/email", "Email Preferences"))
	mux.HandleFunc("POST /prefs/email", func(w http.ResponseWriter, _ *http.Request) { saved(w) })
	mux.HandleFunc("GET /prefs/alerts", a.tokenForm("/prefs/alerts", "Alert Preferences"))
	mux.HandleFunc("POST /prefs/alerts", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("csrf_token") != "" && !a.csrf.valid(r) {
			csrfRejected(w)
			return
		}
		saved(w)
	})
	mux.HandleFunc("GET /safe/prefs/email", a.tokenForm("/safe/prefs/email", "Email Preferences (safe)"))
	mux.HandleFunc("POST /safe/prefs/email", func(w http.ResponseWriter, r *http.Request) {
		if !a.csrf.valid(r) {
			csrfRejected(w)
			return
		}
		saved(w)
	})
}
