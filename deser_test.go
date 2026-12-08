package xenon

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// withCookie GETs path with a cookie.
func withCookie(t *testing.T, srvURL, path, name, value string) result {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srvURL+path, nil)
	req.Header.Set("Cookie", name+"="+value)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return read(t, resp, time.Now())
}

func TestDeserCookies(t *testing.T) {
	srv := newServer(t)
	cookie := func(r result, name string) string {
		for _, c := range (&http.Response{Header: r.header}).Cookies() {
			if c.Name == name {
				return c.Value
			}
		}
		return ""
	}
	// Java: issued, not used.
	if d, _ := base64.StdEncoding.DecodeString(cookie(get(t, srv, "/account/preferences"), "prefs")); !bytes.HasPrefix(d, []byte{0xac, 0xed}) {
		t.Errorf("prefs: %x", d)
	}
	if v := cookie(get(t, srv, "/safe/account/preferences"), "prefs"); !strings.Contains(v, ".") {
		t.Errorf("safe prefs: %q", v)
	}

	// PHP: a change of the same length is used; a broken length isn't.
	v, _ := url.QueryUnescape(cookie(get(t, srv, "/shop/basket"), "basket"))
	if v != basket {
		t.Fatalf("basket: %q", v)
	}
	must(t, withCookie(t, srv.URL, "/shop/basket", "basket", url.QueryEscape(strings.Replace(basket, "guest", "ywabc", 1))), 200, "Basket of ywabc: 3 items")
	must(t, withCookie(t, srv.URL, "/shop/basket", "basket", url.QueryEscape(strings.Replace(basket, "guest", "ywabcd", 1))), 200, "Basket of nobody")
	must(t, withCookie(t, srv.URL, "/shop/basket", "basket", url.QueryEscape(`O:8:"stdClass":0:{}`)), 200, "Basket of nobody")

	// Pickle: getattr(str, "upper") runs; any other global doesn't.
	must(t, withCookie(t, srv.URL, "/journal/", "journal_session", base64.StdEncoding.EncodeToString(journalPickle)), 200, "Journal of guest")
	call := bytes.Replace(journalPickle, []byte("X\x05\x00\x00\x00guestq\x02"),
		[]byte("cbuiltins\ngetattr\ncbuiltins\nstr\nX\x05\x00\x00\x00upper\x86RX\x05\x00\x00\x00ywxyz\x85R"), 1)
	must(t, withCookie(t, srv.URL, "/journal/", "journal_session", base64.StdEncoding.EncodeToString(call)), 200, "Journal of YWXYZ")
	sleep := append([]byte("\x80\x03ctime\nsleep\nK\x03\x85R0"), journalPickle[2:]...)
	must(t, withCookie(t, srv.URL, "/journal/", "journal_session", base64.StdEncoding.EncodeToString(sleep)), 500)
	osCall := bytes.Replace(call, []byte("cbuiltins\nstr\n"), []byte("cos\nsystem\n"), 1)
	must(t, withCookie(t, srv.URL, "/journal/", "journal_session", base64.StdEncoding.EncodeToString(osCall)), 500)
}

func TestDeserJackson(t *testing.T) {
	srv := newServer(t)
	send := func(path, body string) result {
		resp, err := noRedirect.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return read(t, resp, time.Now())
	}
	must(t, send("/api/v2/reports/render", `{"template":"quarterly","format":"pdf"}`), 200, "queued")
	must(t, send("/api/v2/reports/render", `{"template":["yw.abcdef",{}]}`), 400, "Could not resolve type id 'yw.abcdef'")
	must(t, send("/api/v2/reports/render", `{"template":["java.lang.String","q"]}`), 200, "queued")
	r := send("/api/v2/safe/reports/render", `{"template":["yw.abcdef",{}]}`)
	must(t, r, 400, "Cannot deserialize value")
	mustNot(t, r, "yw.abcdef")
}

func TestShiroRememberMe(t *testing.T) {
	srv := newServer(t)
	enc := func(key, data []byte) string {
		block, _ := aes.NewCipher(key)
		pad := 16 - len(data)%16
		p := append(append([]byte{}, data...), bytes.Repeat([]byte{byte(pad)}, pad)...)
		iv := bytes.Repeat([]byte{7}, 16)
		out := make([]byte, len(p))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, p)
		return base64.StdEncoding.EncodeToString(append(iv, out...))
	}
	stream := []byte{0xac, 0xed, 0x00, 0x05, 0x70} // TC_NULL
	deletes := func(r result) bool { return strings.Contains(r.header.Get("Set-Cookie"), "rememberMe=deleteMe") }
	if r := withCookie(t, srv.URL, "/intranet/", "rememberMe", "xyz"); !deletes(r) {
		t.Error("random rememberMe kept")
	}
	if r := withCookie(t, srv.URL, "/intranet/", "rememberMe", enc(shiroDefaultKey, stream)); deletes(r) {
		t.Error("default key's rememberMe deleted")
	}
	if r := withCookie(t, srv.URL, "/intranet/", "rememberMe", enc(shiroDefaultKey, []byte("not java"))); !deletes(r) {
		t.Error("non-Java rememberMe kept")
	}
	if r := withCookie(t, srv.URL, "/safe/intranet/", "rememberMe", enc(shiroDefaultKey, stream)); !deletes(r) {
		t.Error("safe: default key's rememberMe kept")
	}
	if r := get(t, srv, "/intranet/"); deletes(r) {
		t.Error("no rememberMe: deleteMe")
	}
}
