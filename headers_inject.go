package xenon

import (
	"html"
	"net/http"
	"strings"
)

// CRLF injection and Host header injection (scenarios crlf-lang,
// host-header-recover).

// lang stores the chosen language in a header, keeping line breaks
// (scenario crlf-lang). Go's server would turn them into spaces, so the
// split a vulnerable server makes is simulated: each line after a break
// becomes a header of its own.
func (a *app) lang(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query().Get("set")
	lines := strings.FieldsFunc(v, func(c rune) bool { return c == '\r' || c == '\n' })
	if len(lines) > 0 {
		w.Header().Set("Content-Language", lines[0])
		for _, l := range lines[1:] {
			if k, val, ok := strings.Cut(l, ":"); ok && !strings.ContainsAny(k, " \t") && k != "" {
				w.Header().Add(k, strings.TrimSpace(val))
			}
		}
	}
	render(w, http.StatusOK, "Language", backLink+"<p>Language saved.</p>")
}

// safeLang lets Go write the header, which removes line breaks.
func (a *app) safeLang(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Language", r.URL.Query().Get("set"))
	render(w, http.StatusOK, "Language", backLink+"<p>Language saved.</p>")
}

func recoverPage(host string) string {
	return backLink + `<h1>Recover your account</h1>
<form method="post" action="/reset"><input name="username"><button>Send link</button></form>
<p>We will email you a link like <a href="https://` + html.EscapeString(host) + `/reset/confirm?token=...">https://` +
		html.EscapeString(host) + `/reset/confirm</a>.</p>`
}

// recoverAccount builds the reset link from X-Forwarded-Host, or Host
// (scenario host-header-recover).
func (a *app) recoverAccount(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if f := r.Header.Get("X-Forwarded-Host"); f != "" {
		host = f
	}
	render(w, http.StatusOK, "Recover Account", recoverPage(host))
}

// safeRecoverAccount uses the configured host name.
func (a *app) safeRecoverAccount(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Recover Account", recoverPage("xenon.example"))
}
