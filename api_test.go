package xenon

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func postJSON(t *testing.T, srv *httptest.Server, path string, body any) result {
	t.Helper()
	b, _ := json.Marshal(body)
	start := time.Now()
	resp, err := noRedirect.Post(srv.URL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return read(t, resp, start)
}

func TestOpenAPI(t *testing.T) {
	srv := newServer(t)
	r := get(t, srv, "/openapi.json")
	must(t, r, 200, `"openapi": "3.0.3"`, `"/orders/search"`)
	if !json.Valid([]byte(r.body)) {
		t.Fatal("the OpenAPI document is not valid JSON")
	}

	must(t, get(t, srv, "/api/v2/inventory?sku=WID-001"), 200, "Blue Widget")
	must(t, get(t, srv, "/api/v2/inventory?sku=WID-001'"), 500, mysqlSyntax)
	r = get(t, srv, "/api/v2/safe/inventory?sku=WID-001'")
	must(t, r, 200)
	mustNot(t, r, mysqlSyntax)

	quote := map[string]any{"customer": map[string]string{"email": "a@example.com'"}}
	must(t, postJSON(t, srv, "/api/v2/orders/search", quote), 500, mysqlSyntax)
	r = postJSON(t, srv, "/api/v2/safe/orders/search", quote)
	must(t, r, 200)
	mustNot(t, r, mysqlSyntax)

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v2/orders/1001", nil)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("DELETE = %d", resp.StatusCode)
	}
}

func TestGraphQL(t *testing.T) {
	srv := newServer(t)
	intro := map[string]any{"query": "query { __schema { queryType { name } types { name } } }"}
	r := postJSON(t, srv, "/graphql", intro)
	must(t, r, 200, `"__schema"`, `"safeProduct"`, `"addReview"`)
	must(t, postJSON(t, srv, "/safe/graphql", intro), 400, "introspection is not allowed")

	q := "query($v: String!) { product(name: $v) { __typename } }"
	must(t, postJSON(t, srv, "/graphql", map[string]any{"query": q, "variables": map[string]string{"v": "widget"}}), 200, `"product"`)
	must(t, postJSON(t, srv, "/graphql", map[string]any{"query": q, "variables": map[string]string{"v": "widget'"}}), 200, mysqlSyntax)
	must(t, get(t, srv, `/graphql?query=%7Bproduct(name:%22x'%22)%7Bid%7D%7D`), 200, mysqlSyntax)

	safe := "query($v: String!) { safeProduct(name: $v) { __typename } }"
	r = postJSON(t, srv, "/graphql", map[string]any{"query": safe, "variables": map[string]string{"v": "widget'"}})
	must(t, r, 200, `"safeProduct"`)
	mustNot(t, r, mysqlSyntax)

	must(t, postJSON(t, srv, "/graphql", map[string]any{"query": `mutation { addReview(productId: "1", text: "x") }`}), 200,
		"Mutations are disabled")
	must(t, get(t, srv, "/graphql"), 400, "Must provide query string")
}

func TestExposedToolingAndCredentials(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/.git-credentials"), 200, "https://deploy:")
	must(t, get(t, srv, "/.vscode/sftp.json"), 200, `"password"`)
	must(t, get(t, srv, "/.htpasswd"), 200, "admin:$apr1$")
	must(t, get(t, srv, "/console"), 200, "Werkzeug Debugger", "EVALEX_TRUSTED = false")
	must(t, get(t, srv, "/actuator"), 200, `"heapdump"`)
	must(t, get(t, srv, "/actuator/env"), 200, `"activeProfiles"`)
	must(t, get(t, srv, "/actuator/heapdump"), 404)
	must(t, get(t, srv, "/_profiler/"), 200, "<title>Symfony Profiler</title>")
	must(t, get(t, srv, "/_ignition/health-check"), 200, `"can_execute_commands":true`)
}

func TestPathScenarios(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/catalog/item/1001"), 200, "Blue Widget")
	must(t, get(t, srv, "/catalog/item/1001'"), 500, mysqlSyntax)
	r := get(t, srv, "/safe/catalog/item/1001'")
	must(t, r, 200)
	mustNot(t, r, mysqlSyntax)
	must(t, get(t, srv, "/api/v2/orders/1001"), 200, `"status":"open"`)
	must(t, get(t, srv, "/api/v2/orders/1001'"), 500, mysqlSyntax)
	must(t, get(t, srv, "/api/v2/safe/orders/1001'"), 400, "invalid order id")
}
