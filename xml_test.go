package xenon

import (
	"bytes"
	"mime/multipart"
	"net/url"
	"strings"
	"testing"
	"time"
)

const xxeDoc = `<?xml version="1.0"?><!DOCTYPE stock [<!ENTITY x SYSTEM "file:///etc/passwd">]><stock><sku>&x;</sku><quantity>1</quantity></stock>`

func TestXMLScenarios(t *testing.T) {
	srv := newServer(t)
	send := func(path, ct, body string) result {
		start := time.Now()
		resp, err := noRedirect.Post(srv.URL+path, ct, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return read(t, resp, start)
	}
	must(t, send("/api/v2/stock/import", "application/xml", `<stock><sku>WID-1</sku><quantity>2</quantity></stock>`), 200, "Imported 2 of WID-1")
	must(t, send("/api/v2/stock/import", "application/xml", xxeDoc), 200, "root:x:0:0:")
	must(t, send("/api/v2/stock/import", "application/xml", `<stock><sku>WID-1&#39;</sku></stock>`), 500, mysqlSyntax)
	must(t, send("/api/v2/safe/stock/import", "application/xml", xxeDoc), 400, "DOCTYPE is not allowed")
	r := send("/api/v2/safe/stock/import", "application/xml", `<stock><sku>WID-1&#39;</sku></stock>`)
	must(t, r, 200)
	mustNot(t, r, mysqlSyntax)

	ct := `<?xml version="1.0"?><!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/passwd">]><root><customer><email>&x;</email></customer></root>`
	must(t, send("/api/v2/orders/search", "application/xml", ct), 200, "root:x:0:0:")
	must(t, send("/api/v2/safe/orders/search", "application/xml", ct), 400)
	must(t, send("/api/v2/orders/search", "application/json", `{"customer":{"email":"a@example.com"}}`), 200, `"orders"`)
}

func TestMultipartScenario(t *testing.T) {
	srv := newServer(t)
	multi := func(path, name string) result {
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		_ = w.WriteField("display_name", name)
		f, _ := w.CreateFormFile("avatar", "a.txt")
		_, _ = f.Write([]byte("x"))
		_ = w.Close()
		start := time.Now()
		resp, err := noRedirect.Post(srv.URL+path, w.FormDataContentType(), &b)
		if err != nil {
			t.Fatal(err)
		}
		return read(t, resp, start)
	}
	must(t, get(t, srv, "/profile/edit"), 200, `enctype="multipart/form-data"`)
	must(t, multi("/profile/edit", "Ann"), 200, "Saved Ann (1 file)")
	must(t, multi("/profile/edit", "Ann'"), 500, mysqlSyntax)
	r := multi("/safe/profile/edit", "Ann'")
	must(t, r, 200)
	mustNot(t, r, mysqlSyntax)
	must(t, post(t, srv, "/profile/edit", url.Values{"display_name": {"Ann'"}}), 415)
}
