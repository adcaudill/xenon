package xenon

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
)

// reservedTLDs are top-level domains reserved for testing (RFC 2606, RFC
// 6761). The open redirect only follows URLs on them, so it cannot send
// anyone to a real site.
var reservedTLDs = []string{".invalid", ".test", ".example", ".localhost"}

// redirectHost returns the host a browser would go to for target: backslashes
// count as slashes, and a protocol-relative URL keeps the current scheme.
func redirectHost(target string) string {
	u, err := url.Parse(strings.ReplaceAll(target, `\`, "/"))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// goRedirect sends the browser wherever url says (scenario open-redirect),
// like a click-tracking or "leaving this site" endpoint with no validation.
// To stay harmless, absolute URLs are followed only to reserved test
// domains; other hosts go to /.
func (a *app) goRedirect(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	if host := redirectHost(target); host != "" {
		allowed := false
		for _, tld := range reservedTLDs {
			allowed = allowed || strings.HasSuffix(host, tld)
		}
		if !allowed {
			target = "/"
		}
	}
	if target == "" {
		target = "/"
	}
	w.Header().Set("Location", target) // as given: no path cleaning
	w.WriteHeader(http.StatusFound)
}

// safeGoRedirect accepts only same-site paths (scenario open-redirect-safe).
func (a *app) safeGoRedirect(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, `/\`) {
		target = "/"
	}
	http.Redirect(w, r, target, http.StatusFound) //nolint:gosec // validated above: same-site paths only
}

// domWelcomeScript greets the visitor by the name in the URL fragment,
// writing it with innerHTML (scenario dom-xss).
const domWelcomeScript = `var name = decodeURIComponent(location.hash.slice(1)) || "visitor";
document.getElementById("greeting").innerHTML = "Welcome back, " + name + "!";`

// safeDOMWelcomeScript writes the name as text (scenario dom-xss-safe).
const safeDOMWelcomeScript = `var name = decodeURIComponent(location.hash.slice(1)) || "visitor";
document.getElementById("greeting").textContent = "Welcome back, " + name + "!";`

// scriptHashCSP allows only the given inline script, so markup injected
// into the page cannot run script of its own.
func scriptHashCSP(script string) string {
	sum := sha256.Sum256([]byte(script))
	return "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func domWelcomeBody(script string) string {
	return backLink + `<h1>Welcome</h1>
<p id="greeting"></p>
<p>Share a personal welcome: <a href="#Ada">#Ada</a></p>
<script>` + script + `</script>`
}

func (a *app) domWelcome(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Security-Policy", scriptHashCSP(domWelcomeScript))
	render(w, http.StatusOK, "Xenon Welcome", domWelcomeBody(domWelcomeScript))
}

func (a *app) safeDOMWelcome(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Security-Policy", scriptHashCSP(safeDOMWelcomeScript))
	render(w, http.StatusOK, "Xenon Welcome", domWelcomeBody(safeDOMWelcomeScript))
}
