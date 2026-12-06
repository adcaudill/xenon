package xenon

import (
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"path"
	"strings"
	"time"
)

// The JWT API accepts a bearer token from GET /xenon-jwt/token, signed
// HS256 with a secret random to each instance. Each endpoint under
// /xenon-jwt/api/ checks tokens with one classic flaw (scenarios
// jwt-signature-unverified, jwt-none-accepted, jwt-jwk-trusted, and
// jwt-kid-traversal); /safe/xenon-jwt/api/me checks them properly. The kid
// flaw is simulated: a kid that resolves to /dev/null selects an empty key,
// and nothing is read from the disk. The pages are not linked: the JWT test
// starts its crawl at /xenon-jwt/.

type jwtParts struct {
	header map[string]any
	claims map[string]any
	signed string // header.claims, as sent
	sig    []byte
}

func parseToken(r *http.Request) (*jwtParts, bool) {
	auth := r.Header.Get("Authorization")
	raw, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok {
		return nil, false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, false
	}
	enc := base64.RawURLEncoding
	h, err1 := enc.DecodeString(parts[0])
	c, err2 := enc.DecodeString(parts[1])
	sig, err3 := enc.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, false
	}
	p := &jwtParts{signed: parts[0] + "." + parts[1], sig: sig}
	if json.Unmarshal(h, &p.header) != nil || json.Unmarshal(c, &p.claims) != nil {
		return nil, false
	}
	return p, true
}

func (p *jwtParts) alg() string { s, _ := p.header["alg"].(string); return s }

// hmacOK verifies an HS256 signature with key.
func (p *jwtParts) hmacOK(key []byte) bool {
	if p.alg() != "HS256" {
		return false
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(p.signed))
	return hmac.Equal(m.Sum(nil), p.sig)
}

// embeddedKeyOK verifies an RS256 signature with the RSA key in the token's
// own jwk header, which is the flaw: anyone can sign with their own key.
func (p *jwtParts) embeddedKeyOK() bool {
	jwk, _ := p.header["jwk"].(map[string]any)
	if p.alg() != "RS256" || jwk == nil {
		return false
	}
	n, _ := jwk["n"].(string)
	e, _ := jwk["e"].(string)
	nb, err1 := base64.RawURLEncoding.DecodeString(n)
	eb, err2 := base64.RawURLEncoding.DecodeString(e)
	if err1 != nil || err2 != nil || len(eb) > 4 {
		return false
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
	sum := sha256.Sum256([]byte(p.signed))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], p.sig) == nil
}

func (a *app) jwtToken(w http.ResponseWriter, _ *http.Request) {
	claims, _ := json.Marshal(map[string]any{"sub": "admin", "role": "member", "exp": time.Now().Add(time.Hour).Unix()})
	tokenJSON(w, "access_token", signJWT(`{"alg":"HS256","typ":"JWT"}`, string(claims), a.jwtSecret))
}

func jwtIndex(w http.ResponseWriter, _ *http.Request) {
	var b strings.Builder
	b.WriteString("<h1>Token API</h1><ul class=\"links\">")
	for _, p := range []string{"/xenon-jwt/api/me", "/xenon-jwt/api/legacy", "/xenon-jwt/api/keys", "/xenon-jwt/api/files",
		"/safe/xenon-jwt/api/me"} {
		b.WriteString(`<li><a href="` + p + `">` + p + `</a></li>`)
	}
	b.WriteString("</ul>")
	render(w, http.StatusOK, "Token API", b.String())
}

// jwtEndpoint answers with the token's claims when accept passes, and 401
// otherwise.
func jwtEndpoint(accept func(*jwtParts) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p, ok := parseToken(r)
		if !ok || !accept(p) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid token"}` + "\n"))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"user": p.claims["sub"], "role": p.claims["role"]})
	}
}

func (a *app) jwtRoutes(mux *http.ServeMux) {
	secret := []byte(a.jwtSecret)
	mux.HandleFunc("GET /xenon-jwt/{$}", jwtIndex)
	mux.HandleFunc("GET /xenon-jwt/token", a.jwtToken)
	// Decodes the claims and never checks the signature.
	mux.HandleFunc("GET /xenon-jwt/api/me", jwtEndpoint(func(*jwtParts) bool { return true }))
	// Accepts unsigned tokens, whatever the case of "none".
	mux.HandleFunc("GET /xenon-jwt/api/legacy", jwtEndpoint(func(p *jwtParts) bool {
		return (strings.EqualFold(p.alg(), "none") && len(p.sig) == 0) || p.hmacOK(secret)
	}))
	// Trusts a key embedded in the token.
	mux.HandleFunc("GET /xenon-jwt/api/keys", jwtEndpoint(func(p *jwtParts) bool { return p.embeddedKeyOK() || p.hmacOK(secret) }))
	// Uses kid as a key file path (simulated: /dev/null is an empty key).
	mux.HandleFunc("GET /xenon-jwt/api/files", jwtEndpoint(func(p *jwtParts) bool {
		if kid, ok := p.header["kid"].(string); ok && path.Clean("/keys/"+kid) == "/dev/null" {
			return p.hmacOK(nil)
		}
		return p.hmacOK(secret)
	}))
	mux.HandleFunc("GET /safe/xenon-jwt/api/me", jwtEndpoint(func(p *jwtParts) bool { return p.hmacOK(secret) }))
}
