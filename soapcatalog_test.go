package xenon

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSOAPActionScenario(t *testing.T) {
	srv := httptest.NewServer(New(Options{}))
	defer srv.Close()
	body := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
		`<GetProduct xmlns="http://xenon.test/catalog"><sku>1</sku></GetProduct></soap:Body></soap:Envelope>`
	post := func(path, action string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "text/xml; charset=utf-8")
		req.Header.Set("SOAPAction", `"`+action+`"`)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if s, b := post("/soap/catalog.asmx", "http://xenon.test/catalog/ListOrders"); s != 200 || !strings.Contains(b, "GetProductResponse") {
		t.Errorf("spoofed: %d %s", s, b)
	}
	if s, b := post("/safe/soap/catalog.asmx", "http://xenon.test/catalog/ListOrders"); s != 500 || !strings.Contains(b, "Fault") {
		t.Errorf("safe, spoofed: %d %s", s, b)
	}
	if s, b := post("/safe/soap/catalog.asmx", "http://xenon.test/catalog/GetProduct"); s != 200 || !strings.Contains(b, "GetProductResponse") {
		t.Errorf("safe, matching: %d %s", s, b)
	}
}
