package xenon

import (
	"html"
	"net/http"
)

// noScriptCSP keeps the reflected-XSS scenario from executing in browsers
// while leaving the unencoded reflection visible to scanners.
const noScriptCSP = "default-src 'none'; style-src 'unsafe-inline'"

func greetBody(action, name string) string {
	return backLink + `<h1>Greetings</h1>
<form method="get" action="` + action + `">
  <input type="text" name="name" placeholder="Your name" />
  <button type="submit">Greet me</button>
</form>
<div class="alert-info">Hello, ` + name + `!</div>`
}

// greet reflects the name without encoding (scenario xss-reflected-greet).
func (a *app) greet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Greetings", greetBody("/greet", r.URL.Query().Get("name")))
}

// safeGreet encodes the name (scenario xss-greet-safe).
func (a *app) safeGreet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Greetings", greetBody("/safe/greet", html.EscapeString(r.URL.Query().Get("name"))))
}
