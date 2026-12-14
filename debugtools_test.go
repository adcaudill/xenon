package xenon

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDebugToolScenarios(t *testing.T) {
	srv := httptest.NewServer(New(Options{}))
	defer srv.Close()
	get := func(path string) (int, http.Header, string) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b)
	}
	_, h, _ := get("/reports/daily")
	if b, err := base64.StdEncoding.DecodeString(h.Get("X-ChromeLogger-Data")); err != nil || !strings.Contains(string(b), `"rows"`) {
		t.Errorf("chromelogger: %q %v", b, err)
	}
	if _, h, _ := get("/safe/reports/daily"); h.Get("X-ChromeLogger-Data") != "" {
		t.Error("safe twin sends a log")
	}
	_, h, _ = get("/shop/offers")
	if _, _, b := get("/__clockwork/" + h.Get("X-Clockwork-Id")); !strings.Contains(b, `"controller"`) {
		t.Errorf("clockwork record: %s", b)
	}
	if status, _, _ := get("/__clockwork/0000"); status != http.StatusNotFound {
		t.Errorf("another id: %d", status)
	}
}
