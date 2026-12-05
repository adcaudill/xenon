package xenon

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestSecretScenarios(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/checkout"), 200, `<script src="/static/js/checkout.js">`)
	must(t, get(t, srv, "/static/js/checkout.js"), 200, fakeStripeSecret, fakeGoogleKey, "sourceMappingURL=checkout.js.map")
	must(t, get(t, srv, "/static/js/checkout.js.map"), 200, `"version":3`, fakeGitHubToken)
	r := get(t, srv, "/safe/static/js/checkout.js")
	must(t, r, 200, fakeStripePublic)
	mustNot(t, r, "sk_", "sourceMappingURL")
	must(t, get(t, srv, "/safe/static/js/checkout.js.map"), 404)
}

func TestJWTScenarios(t *testing.T) {
	srv := newServer(t)
	header := func(path string) string {
		r := get(t, srv, path)
		tok := strings.Split(strings.Split(r.body, `":"`)[1], `"`)[0]
		h, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[0])
		c, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
		return string(h) + string(c)
	}
	if h := header("/api/token"); !strings.Contains(h, `"HS256"`) || strings.Contains(h, `"exp"`) {
		t.Errorf("/api/token: %s", h)
	}
	if h := header("/safe/api/token"); !strings.Contains(h, `"exp"`) {
		t.Errorf("/safe/api/token: %s", h)
	}
	if h := header("/api/session-legacy"); !strings.Contains(h, `"none"`) {
		t.Errorf("/api/session-legacy: %s", h)
	}
	if signJWT(`{}`, `{}`, "secret") == signJWT(`{}`, `{}`, "other") {
		t.Error("signatures do not depend on the secret")
	}
}
