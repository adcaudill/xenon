package xenon

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
)

// weakPromoCSP is a policy written the way many sites write them (scenario
// csp-weak): 'unsafe-inline' for inline script, an allowlisted public CDN
// (which hosts AngularJS), and an unquoted self, which makes "self" a host
// name rather than the keyword.
const weakPromoCSP = "default-src 'self'; script-src self 'unsafe-inline' https://cdnjs.cloudflare.com; object-src 'none'"

const promoBody = backLink + `<h1>Spring Promotion</h1>
<p>Our widgets are 20% off this month.</p>
<p id="countdown">Offer ends soon.</p>`

// promo serves a page under the weak policy (scenario csp-weak).
func (a *app) promo(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Security-Policy", weakPromoCSP)
	render(w, http.StatusOK, "Xenon Promotion", promoBody)
}

// safePromo serves the page under a strict policy (scenario csp-strict): a
// fresh nonce per response with 'strict-dynamic', no plugins, and no <base>.
func (a *app) safePromo(w http.ResponseWriter, _ *http.Request) {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	nonce := base64.StdEncoding.EncodeToString(b)
	w.Header().Set("Content-Security-Policy",
		"script-src 'nonce-"+nonce+"' 'strict-dynamic'; object-src 'none'; base-uri 'none'")
	render(w, http.StatusOK, "Xenon Promotion", promoBody)
}
