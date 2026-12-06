package xenon

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// portalRequest sends a request with the portal cookie set to sid ("" for
// none), returning the status and the cookie the response sets, if any.
func portalRequest(t *testing.T, method, u, sid string, form url.Values) (int, string) {
	t.Helper()
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, u, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if sid != "" {
		req.Header.Set("Cookie", portalCookie+"="+sid)
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	set := ""
	for _, c := range resp.Cookies() {
		if c.Name == portalCookie {
			set = c.Value
		}
	}
	return resp.StatusCode, set
}

func TestPortalSessions(t *testing.T) {
	srv := newServer(t)
	creds := url.Values{"username": {"admin"}, "password": {"admin123"}}
	for _, safe := range []bool{false, true} {
		base := srv.URL + portalBase(safe)
		_, anon := portalRequest(t, "GET", base+"login", "", nil)
		if anon == "" {
			t.Fatalf("safe=%v: no anonymous session", safe)
		}
		_, issued := portalRequest(t, "POST", base+"login", anon, creds)
		sid := anon
		if issued != "" {
			sid = issued
		}
		if fixated := sid == anon; fixated == safe {
			t.Errorf("safe=%v: session ID kept at sign-in = %v", safe, fixated)
		}
		if status, _ := portalRequest(t, "GET", base, sid, nil); status != http.StatusOK {
			t.Fatalf("safe=%v: not signed in (%d)", safe, status)
		}
		logout := "GET"
		if safe {
			logout = "POST"
		}
		if _, cleared := portalRequest(t, logout, base+"logout", sid, url.Values{}); cleared != "" {
			t.Errorf("safe=%v: sign-out did not clear the cookie", safe)
		}
		status, _ := portalRequest(t, "GET", base, sid, nil)
		if stillValid := status == http.StatusOK; stillValid == safe {
			t.Errorf("safe=%v: session valid after sign-out = %v", safe, stillValid)
		}
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func hs256(header, claims string, key []byte) string {
	signed := b64([]byte(header)) + "." + b64([]byte(claims))
	m := hmac.New(sha256.New, key)
	m.Write([]byte(signed))
	return signed + "." + b64(m.Sum(nil))
}

func TestJWTAPI(t *testing.T) {
	srv := newServer(t)
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	resp, err := http.Get(srv.URL + "/xenon-jwt/token")
	if err != nil {
		t.Fatal(err)
	}
	_ = json.NewDecoder(resp.Body).Decode(&tok)
	_ = resp.Body.Close()
	parts := strings.Split(tok.AccessToken, ".")
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])

	tampered := parts[0] + "." + parts[1] + "." + b64([]byte("not the signature"))
	none := b64([]byte(`{"alg":"nOnE","typ":"JWT"}`)) + "." + parts[1] + "."
	kid := hs256(`{"alg":"HS256","typ":"JWT","kid":"../../../../dev/null"}`, string(claims), nil)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwkHeader, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT",
		"jwk": map[string]string{"kty": "RSA", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}})
	signed := b64(jwkHeader) + "." + parts[1]
	sum := sha256.Sum256([]byte(signed))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	jwk := signed + "." + b64(sig)

	accepted := func(path, token string) bool {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	forged := map[string]string{"tampered": tampered, "none": none, "jwk": jwk, "kid": kid}
	want := map[string][]string{
		"/xenon-jwt/api/me":      {"tampered", "none", "jwk", "kid"},
		"/xenon-jwt/api/legacy":  {"none"},
		"/xenon-jwt/api/keys":    {"jwk"},
		"/xenon-jwt/api/files":   {"kid"},
		"/safe/xenon-jwt/api/me": {},
	}
	for path, accepts := range want {
		if !accepted(path, tok.AccessToken) {
			t.Errorf("%s rejects the real token", path)
		}
		if accepted(path, "garbage") {
			t.Errorf("%s accepts garbage", path)
		}
		for name, token := range forged {
			wantOK := strings.Contains(strings.Join(accepts, ","), name)
			if got := accepted(path, token); got != wantOK {
				t.Errorf("%s accepts the %s token = %v, want %v", path, name, got, wantOK)
			}
		}
	}
}
