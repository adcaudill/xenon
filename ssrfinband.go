package xenon

import (
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
)

// The in-band SSRF scenario simulates a link preview that fetches the URL
// it's given and shows what came back. It "fetches" only what it can answer
// from itself: its own pages (for its own host, or the loopback address on
// any port, as the server would see itself), a fake cloud metadata index,
// and the fake /etc/passwd. Nothing leaves the process.

const fakeMetadataIndex = "ami-id\nami-launch-index\nami-manifest-path\nblock-device-mapping/\nhostname\ninstance-id\nlocal-ipv4\n"

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// simulatedFetch returns what fetching u would show, and whether anything
// came back.
func (a *app) simulatedFetch(r *http.Request, raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	switch {
	case u.Scheme == "file" && u.Path == "/etc/passwd":
		return fakePasswd, true
	case u.Scheme == "http" && u.Hostname() == "169.254.169.254" && u.Path == "/latest/meta-data/":
		return fakeMetadataIndex, true
	case (u.Scheme == "http" || u.Scheme == "https") && (strings.EqualFold(u.Host, r.Host) || isLoopback(u.Hostname())):
		if strings.HasPrefix(u.Path, "/tools/fetch") {
			return "", false // not itself, again
		}
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, u.RequestURI(), nil)
		req.Host = r.Host
		a.mux.ServeHTTP(w, req)
		return w.Body.String(), w.Code < 400
	}
	return "", false
}

func fetchBody(action, raw, shown string) string {
	return backLink + `<h1>Link preview</h1>
<form method="get" action="` + action + `"><input type="text" name="url" value="` + html.EscapeString(raw) + `" /><button>Preview</button></form>
` + shown
}

// toolsFetch simulates a link preview that fetches any URL (scenario
// ssrf-inband-preview).
func (a *app) toolsFetch(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("url")
	if raw == "" {
		raw = "https://partner.example/"
	}
	shown := "<p>Nothing to show.</p>"
	if body, ok := a.simulatedFetch(r, raw); ok {
		shown = "<pre>" + html.EscapeString(body) + "</pre>"
	}
	render(w, http.StatusOK, "Xenon Link Preview", fetchBody("/tools/fetch", raw, shown))
}

// safeToolsFetch previews only its partner's site.
func (a *app) safeToolsFetch(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("url")
	render(w, http.StatusOK, "Xenon Link Preview", fetchBody("/safe/tools/fetch", raw, "<p>Only https://partner.example/ can be previewed.</p>"))
}
