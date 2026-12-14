package xenon

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPaymentScenarios(t *testing.T) {
	srv := httptest.NewServer(New(Options{}))
	defer srv.Close()
	get := func(path string) (http.Header, string) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.Header, string(b)
	}
	h, b := get("/shop/checkout")
	if h.Get("Content-Security-Policy") != "" || !strings.Contains(b, `autocomplete="cc-number"`) ||
		!strings.Contains(b, "googletagmanager.com") || !strings.Contains(b, "cvv=123") {
		t.Errorf("checkout: %v %s", h, b)
	}
	h, b = get("/safe/shop/checkout")
	if !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self' https://js.stripe.com") || strings.Contains(b, "cvv=") {
		t.Errorf("safe checkout: %v %s", h, b)
	}
}
