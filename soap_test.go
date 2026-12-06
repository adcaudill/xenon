package xenon

import (
	"net/http"
	"strings"
	"testing"
)

func TestSOAPService(t *testing.T) {
	srv := newServer(t)
	if r := get(t, srv, "/soap/inventory.asmx?wsdl"); !strings.Contains(r.body, `soapAction="http://xenon.test/inventory/GetItem"`) ||
		!strings.Contains(r.body, `location="http://inventory.internal/soap/inventory.asmx"`) {
		t.Errorf("wsdl: %s", r.body)
	}
	call := func(path, id string) (int, string) {
		env := `<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
			`<GetItem xmlns="http://xenon.test/inventory"><id>` + id + `</id></GetItem></soap:Body></soap:Envelope>`
		req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(env))
		req.Header.Set("Content-Type", "text/xml")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b := new(strings.Builder)
		buf := make([]byte, 4096)
		n, _ := resp.Body.Read(buf)
		b.Write(buf[:n])
		return resp.StatusCode, b.String()
	}
	if st, body := call("/soap/inventory.asmx", "1"); st != 200 || !strings.Contains(body, "Blue Widget") {
		t.Errorf("GetItem 1: %d %s", st, body)
	}
	if st, body := call("/soap/inventory.asmx", "1'"); st != 500 || !strings.Contains(body, "error in your SQL syntax") {
		t.Errorf("GetItem quote: %d %s", st, body)
	}
	if st, body := call("/safe/soap/inventory.asmx", "1'"); st != 200 || strings.Contains(body, "SQL") {
		t.Errorf("safe quote: %d %s", st, body)
	}
}
