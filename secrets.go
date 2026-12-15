package xenon

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Secrets in client-side code and JSON Web Tokens (scenarios
// secret-in-script, source-map, jwt-*). Every credential is fake, and is
// assembled from parts at run time so no complete credential-shaped string
// sits in the repository (secret scanners would flag it).

func join(parts ...string) string { return strings.Join(parts, "") }

var (
	fakeStripeSecret = join("sk_", "live_", "51Xenon", "FakeKey0123456789abcdefGHIJ")
	fakeGoogleKey    = join("AIza", "SyXenonFakeMapsKey0123456789abcdefg")
	fakeGitHubToken  = join("ghp_", "XenonFakeToken0123456789abcdefghijkl")
	fakeStripePublic = join("pk_", "live_", "51XenonPublishableKey0123456789")
)

func (a *app) checkout(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		script := "/static/js/checkout.js"
		if safe {
			script = "/safe/static/js/checkout.js"
		}
		render(w, http.StatusOK, "Checkout", backLink+`<h1>Checkout</h1><div id="card"></div>
<script src="`+script+`"></script>`)
	}
}

// checkoutScript embeds a payment provider's secret key and a Maps key
// (scenario secret-in-script), and names its source map (source-map).
func (a *app) checkoutScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write([]byte(`(function(){var c={stripe:"` + fakeStripeSecret + `",maps:"` + fakeGoogleKey + `"};` +
		`window.xenonCheckout=c;})();
//# sourceMappingURL=checkout.js.map
`))
}

// checkoutMap is the script's source map, with the original source: its
// comments hold a deploy token (scenario source-map).
func (a *app) checkoutMap(w http.ResponseWriter, _ *http.Request) {
	src := "// Checkout widget. Deploy with the CI token " + fakeGitHubToken + " (TODO: move to CI secrets).\n" +
		"const config = { stripe: STRIPE_KEY, maps: MAPS_KEY };\nexport default config;\n"
	b, _ := json.Marshal(map[string]any{"version": 3, "file": "checkout.js",
		"sources":        []string{"src/checkout/index.ts", "src/checkout/config.ts"},
		"sourcesContent": []string{src, "export const STRIPE_KEY = process.env.STRIPE_KEY;\n"}, "mappings": "AAAA,SAAS"})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

// safeCheckoutScript holds only a publishable key, which is meant to be
// public, and publishes no source map.
func (a *app) safeCheckoutScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write([]byte(`(function(){window.xenonCheckout={stripe:"` + fakeStripePublic + `"};})();` + "\n"))
}

// signJWT signs an HS256 token, or leaves it unsigned (alg none) when
// secret is empty.
func signJWT(header, claims, secret string) string {
	enc := base64.RawURLEncoding
	signed := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(claims))
	if secret == "" {
		return signed + "."
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(signed))
	return signed + "." + enc.EncodeToString(m.Sum(nil))
}

func tokenJSON(w http.ResponseWriter, field, token string) {
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(map[string]string{field: token, "token_type": "Bearer"})
	_, _ = w.Write(b)
}

// apiToken issues a token signed with the secret "secret", and no expiry
// (scenario jwt-weak-secret).
func (a *app) apiToken(w http.ResponseWriter, _ *http.Request) {
	tokenJSON(w, "access_token", signJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"guest","role":"viewer","iat":1733400000}`, "secret"))
}

// safeAPIToken signs with a long random secret, and the token expires an
// hour after it's issued.
func (a *app) safeAPIToken(w http.ResponseWriter, _ *http.Request) {
	now := time.Now().Unix()
	tokenJSON(w, "access_token", signJWT(`{"alg":"HS256","typ":"JWT"}`,
		fmt.Sprintf(`{"sub":"guest","role":"viewer","iat":%d,"exp":%d}`, now, now+3600), "x7Qm2vR9pL4sT8wZ1kN6bH3jF5dC0gYe"))
}

// legacySession issues an unsigned token, alg "none" (scenario jwt-alg-none).
func (a *app) legacySession(w http.ResponseWriter, _ *http.Request) {
	tokenJSON(w, "token", signJWT(`{"alg":"none","typ":"JWT"}`, `{"sub":"guest","exp":4102444800}`, ""))
}
