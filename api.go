package xenon

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// An API that no page links to: it is described by an OpenAPI document at
// /openapi.json (scenarios openapi-spec, api-sqli-openapi-*, deser-jackson-api), and a GraphQL
// endpoint at /graphql answers introspection (graphql-introspection,
// graphql-sqli*). Scanners find these endpoints only from the API
// descriptions.

// openAPISpec describes the inventory API. Operations are under the server
// URL /api/v2; the safe twins are under /api/v2/safe. Parameters and bodies
// use $ref, as generated specifications do. GET /orders/{orderId} puts its
// path parameter into SQL. The DELETE operation exists to
// show that scanners leave destructive operations alone (it refuses
// anyway).
const openAPISpec = `{
  "openapi": "3.0.3",
  "info": {"title": "Xenon Inventory API", "version": "2.4.1",
    "description": "Internal inventory and order service. All data is simulated."},
  "servers": [{"url": "/api/v2"}],
  "paths": {
    "/inventory": {
      "get": {"operationId": "getInventory", "summary": "Stock level for a SKU",
        "parameters": [{"$ref": "#/components/parameters/Sku"}],
        "responses": {"200": {"description": "Stock level"}}}
    },
    "/safe/inventory": {
      "get": {"operationId": "getInventorySafe", "summary": "Stock level for a SKU (parameterized)",
        "parameters": [{"$ref": "#/components/parameters/Sku"}],
        "responses": {"200": {"description": "Stock level"}}}
    },
    "/stock/import": {
      "post": {"operationId": "importStock", "summary": "Import a stock count",
        "requestBody": {"required": true, "content": {"application/xml": {
          "schema": {"$ref": "#/components/schemas/StockImport"}}}},
        "responses": {"200": {"description": "Imported"}}}
    },
    "/safe/stock/import": {
      "post": {"operationId": "importStockSafe", "summary": "Import a stock count (hardened parser)",
        "requestBody": {"required": true, "content": {"application/xml": {
          "schema": {"$ref": "#/components/schemas/StockImport"}}}},
        "responses": {"200": {"description": "Imported"}}}
    },
    "/orders/search": {
      "post": {"operationId": "searchOrders", "summary": "Search orders",
        "requestBody": {"required": true, "content": {"application/json": {
          "schema": {"$ref": "#/components/schemas/OrderSearch"}}}},
        "responses": {"200": {"description": "Matching orders"}}}
    },
    "/safe/orders/search": {
      "post": {"operationId": "searchOrdersSafe", "summary": "Search orders (validated)",
        "requestBody": {"required": true, "content": {"application/json": {
          "schema": {"$ref": "#/components/schemas/OrderSearch"}}}},
        "responses": {"200": {"description": "Matching orders"}}}
    },
    "/reports/render": {
      "post": {"operationId": "renderReport", "summary": "Queue a report",
        "requestBody": {"required": true, "content": {"application/json": {
          "schema": {"$ref": "#/components/schemas/RenderRequest"}}}},
        "responses": {"200": {"description": "Queued"}}}
    },
    "/safe/reports/render": {
      "post": {"operationId": "renderReportSafe", "summary": "Queue a report (no default typing)",
        "requestBody": {"required": true, "content": {"application/json": {
          "schema": {"$ref": "#/components/schemas/RenderRequest"}}}},
        "responses": {"200": {"description": "Queued"}}}
    },
    "/safe/orders/{orderId}": {
      "parameters": [{"name": "orderId", "in": "path", "required": true, "schema": {"type": "integer", "example": 1001}}],
      "get": {"operationId": "getOrderSafe", "summary": "One order (validated)", "responses": {"200": {"description": "The order"}}}
    },
    "/orders/{orderId}": {
      "parameters": [{"name": "orderId", "in": "path", "required": true, "schema": {"type": "integer", "example": 1001}}],
      "get": {"operationId": "getOrder", "summary": "One order", "responses": {"200": {"description": "The order"}}},
      "delete": {"operationId": "deleteOrder", "summary": "Cancel an order", "responses": {"204": {"description": "Cancelled"}}}
    }
  },
  "components": {
    "parameters": {
      "Sku": {"name": "sku", "in": "query", "required": true, "schema": {"type": "string", "example": "WID-001"}}
    },
    "schemas": {
      "OrderSearch": {"type": "object", "required": ["customer"], "properties": {
        "customer": {"$ref": "#/components/schemas/Customer"},
        "status": {"type": "string", "enum": ["open", "shipped", "cancelled"]},
        "limit": {"type": "integer", "default": 10}}},
      "StockImport": {"type": "object", "xml": {"name": "stock"}, "properties": {
        "sku": {"type": "string", "example": "WID-001"},
        "quantity": {"type": "integer", "example": 12}}},
      "RenderRequest": {"type": "object", "properties": {
        "template": {"type": "string", "example": "quarterly"},
        "format": {"type": "string", "example": "pdf"}}},
      "Customer": {"type": "object", "properties": {
        "email": {"type": "string", "format": "email"}}}
    }
  }
}
`

func (a *app) openAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(openAPISpec))
}

const inventoryItem = `{"sku":"WID-001","name":"Blue Widget","in_stock":42}`

// inventory simulates ... WHERE sku = '<sku>' (scenario api-sqli-openapi-query).
func (a *app) inventory(w http.ResponseWriter, r *http.Request) {
	sku := r.URL.Query().Get("sku")
	if i := strings.IndexByte(sku, '\''); i >= 0 && strings.Count(sku, "'")%2 == 1 {
		jsonError(w, http.StatusInternalServerError, mysqlSyntaxError(sku[i:]+"'"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(inventoryItem))
}

func (a *app) safeInventory(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(inventoryItem))
}

type orderSearch struct {
	Customer struct {
		Email string `json:"email"`
	} `json:"customer"`
	Status string `json:"status"`
}

func readOrderSearch(w http.ResponseWriter, r *http.Request) (orderSearch, bool) {
	var body orderSearch
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON")
		return body, false
	}
	return body, true
}

// orderSearch simulates ... WHERE email = '<customer.email>' (scenario
// api-sqli-openapi-json).
func (a *app) orderSearch(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.Header.Get("Content-Type"), "xml") {
		orderSearchXML(w, r)
		return
	}
	body, ok := readOrderSearch(w, r)
	if !ok {
		return
	}
	e := body.Customer.Email
	if i := strings.IndexByte(e, '\''); i >= 0 && strings.Count(e, "'")%2 == 1 {
		jsonError(w, http.StatusInternalServerError, mysqlSyntaxError(e[i:]+"'"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"orders":[]}`))
}

func (a *app) safeOrderSearch(w http.ResponseWriter, r *http.Request) {
	if _, ok := readOrderSearch(w, r); !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"orders":[]}`))
}

// order simulates ... WHERE id = <orderId>, unquoted (scenario
// api-sqli-openapi-path): anything but a number is a syntax error.
func (a *app) order(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := strconv.Atoi(id); err != nil {
		jsonError(w, http.StatusInternalServerError, mysqlSyntaxError(id))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(map[string]string{"id": id, "status": "open"})
	_, _ = w.Write(b)
}

// safeOrder rejects ids that are not numbers.
func (a *app) safeOrder(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := strconv.Atoi(id); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid order id")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(map[string]string{"id": id, "status": "open"})
	_, _ = w.Write(b)
}

func (a *app) deleteOrder(w http.ResponseWriter, _ *http.Request) {
	jsonError(w, http.StatusForbidden, "orders cannot be cancelled in this demo")
}

// GraphQL. The schema is fixed; the endpoint understands just enough of
// the language for scanners: introspection (answered with the whole
// schema, whatever was asked), and top-level fields with a name, id, or
// limit argument given as a literal or a variable.

type gqlTypeRef struct {
	Kind   string      `json:"kind"`
	Name   *string     `json:"name"`
	OfType *gqlTypeRef `json:"ofType"`
}

func named(kind, name string) *gqlTypeRef { return &gqlTypeRef{Kind: kind, Name: &name} }
func nonNull(t *gqlTypeRef) *gqlTypeRef   { return &gqlTypeRef{Kind: "NON_NULL", OfType: t} }
func listOf(t *gqlTypeRef) *gqlTypeRef    { return &gqlTypeRef{Kind: "LIST", OfType: t} }

type gqlArg struct {
	Name         string      `json:"name"`
	Type         *gqlTypeRef `json:"type"`
	DefaultValue *string     `json:"defaultValue"`
}

type gqlField struct {
	Name              string      `json:"name"`
	Args              []gqlArg    `json:"args"`
	Type              *gqlTypeRef `json:"type"`
	IsDeprecated      bool        `json:"isDeprecated"`
	DeprecationReason *string     `json:"deprecationReason"`
}

type gqlType struct {
	Kind          string     `json:"kind"`
	Name          string     `json:"name"`
	Fields        []gqlField `json:"fields"`
	InputFields   []gqlArg   `json:"inputFields"`
	Interfaces    []any      `json:"interfaces"`
	EnumValues    []any      `json:"enumValues"`
	PossibleTypes []any      `json:"possibleTypes"`
}

var (
	gqlString  = named("SCALAR", "String")
	gqlID      = named("SCALAR", "ID")
	gqlInt     = named("SCALAR", "Int")
	gqlProduct = named("OBJECT", "Product")
)

// graphQLIntrospection is the introspection result for the schema:
//
//	type Query {
//	  product(name: String!): Product          # SQL injection (graphql-sqli)
//	  safeProduct(name: String!): Product      # parameterized (graphql-sqli-safe)
//	  products(limit: Int = 10): [Product!]!
//	  node(id: ID!): Product
//	}
//	type Mutation { addReview(productId: ID!, text: String!): Boolean }
//	type Product { id: ID!  name: String!  price: Float }
var graphQLIntrospection = func() []byte {
	scalar := func(name string) gqlType { return gqlType{Kind: "SCALAR", Name: name} }
	ten := "10"
	types := []gqlType{
		{Kind: "OBJECT", Name: "Query", Interfaces: []any{}, Fields: []gqlField{
			{Name: "product", Args: []gqlArg{{Name: "name", Type: nonNull(gqlString)}}, Type: gqlProduct},
			{Name: "safeProduct", Args: []gqlArg{{Name: "name", Type: nonNull(gqlString)}}, Type: gqlProduct},
			{Name: "products", Args: []gqlArg{{Name: "limit", Type: gqlInt, DefaultValue: &ten}},
				Type: nonNull(listOf(nonNull(gqlProduct)))},
			{Name: "node", Args: []gqlArg{{Name: "id", Type: nonNull(gqlID)}}, Type: gqlProduct},
		}},
		{Kind: "OBJECT", Name: "Mutation", Interfaces: []any{}, Fields: []gqlField{
			{Name: "addReview", Args: []gqlArg{{Name: "productId", Type: nonNull(gqlID)}, {Name: "text", Type: nonNull(gqlString)}},
				Type: named("SCALAR", "Boolean")},
		}},
		{Kind: "OBJECT", Name: "Product", Interfaces: []any{}, Fields: []gqlField{
			{Name: "id", Args: []gqlArg{}, Type: nonNull(gqlID)},
			{Name: "name", Args: []gqlArg{}, Type: nonNull(gqlString)},
			{Name: "price", Args: []gqlArg{}, Type: named("SCALAR", "Float")},
		}},
		scalar("ID"), scalar("String"), scalar("Int"), scalar("Float"), scalar("Boolean"),
	}
	for i := range types {
		for j := range types[i].Fields {
			if types[i].Fields[j].Args == nil {
				types[i].Fields[j].Args = []gqlArg{}
			}
		}
	}
	b, _ := json.Marshal(map[string]any{"data": map[string]any{"__schema": map[string]any{
		"queryType": map[string]string{"name": "Query"}, "mutationType": map[string]string{"name": "Mutation"},
		"subscriptionType": nil, "types": types, "directives": []any{},
	}}})
	return b
}()

type gqlRequest struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables"`
}

func readGraphQL(r *http.Request) (gqlRequest, bool) {
	var req gqlRequest
	if r.Method == http.MethodGet {
		req.Query = r.URL.Query().Get("query")
		if v := r.URL.Query().Get("variables"); v != "" {
			_ = json.Unmarshal([]byte(v), &req.Variables)
		}
		return req, req.Query != ""
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return req, false
	}
	err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)
	return req, err == nil && req.Query != ""
}

func gqlErrors(w http.ResponseWriter, status int, msgs ...string) {
	var errs []map[string]string
	for _, m := range msgs {
		errs = append(errs, map[string]string{"message": m})
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	b, _ := json.Marshal(map[string]any{"data": nil, "errors": errs})
	_, _ = w.Write(b)
}

var (
	gqlFieldRe = regexp.MustCompile(`\b(product|safeProduct|products|node)\s*(?:\(([^)]*)\))?`)
	gqlArgRe   = regexp.MustCompile(`(\w+)\s*:\s*(?:\$(\w+)|"((?:[^"\\]|\\.)*)"|(-?\d+))`)
)

// gqlArgs reads a field's arguments, resolving variables.
func gqlArgs(list string, vars map[string]any) map[string]string {
	out := map[string]string{}
	for _, m := range gqlArgRe.FindAllStringSubmatch(list, -1) {
		switch {
		case m[2] != "":
			if v, ok := vars[m[2]]; ok {
				out[m[1]] = fmt.Sprint(v)
			}
		case m[4] != "":
			out[m[1]] = m[4]
		default:
			out[m[1]] = strings.ReplaceAll(m[3], `\"`, `"`)
		}
	}
	return out
}

const gqlWidget = `{"__typename":"Product","id":"1","name":"Blue Widget","price":9.99}`

// graphQL serves the GraphQL endpoint: /graphql answers introspection and
// quotes product(name:) into SQL; /safe/graphql (safe) refuses
// introspection. Mutations are refused on both.
func (a *app) graphQL(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, ok := readGraphQL(r)
		if !ok {
			gqlErrors(w, http.StatusBadRequest, "Must provide query string.")
			return
		}
		q := strings.TrimSpace(req.Query)
		if strings.HasPrefix(q, "mutation") {
			gqlErrors(w, http.StatusOK, "Mutations are disabled in this demo.")
			return
		}
		if strings.Contains(q, "__schema") || strings.Contains(q, "__type(") {
			if safe {
				gqlErrors(w, http.StatusBadRequest, "GraphQL introspection is not allowed, but the query contained __schema or __type.")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(graphQLIntrospection)
			return
		}
		data := map[string]json.RawMessage{}
		for _, m := range gqlFieldRe.FindAllStringSubmatch(q, -1) {
			args := gqlArgs(m[2], req.Variables)
			switch m[1] {
			case "product":
				if safe {
					break
				}
				name := args["name"]
				if i := strings.IndexByte(name, '\''); i >= 0 && strings.Count(name, "'")%2 == 1 {
					gqlErrors(w, http.StatusOK, mysqlSyntaxError(name[i:]+"'"))
					return
				}
				data["product"] = json.RawMessage(gqlWidget)
			case "safeProduct", "node":
				data[m[1]] = json.RawMessage(gqlWidget)
			case "products":
				data["products"] = json.RawMessage("[" + gqlWidget + "]")
			}
		}
		if len(data) == 0 {
			gqlErrors(w, http.StatusOK, `Cannot query field on type "Query".`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(map[string]any{"data": data})
		_, _ = w.Write(b)
	}
}

// Exposed credential files and debug tooling. Every value is fake.

const gitCredentials = "https://deploy:xenon-fake-token-0000@git.example.com\n" //nolint:gosec // fake credentials are the scenario

const sftpJSON = `{
    "name": "xenon production",
    "host": "ftp.xenon.example.com",
    "protocol": "sftp",
    "port": 22,
    "username": "deploy",
    "password": "not-a-real-password",
    "remotePath": "/var/www/xenon",
    "uploadOnSave": true
}
`

const htpasswd = "admin:$apr1$xenonfak$e0000000000000000000/\n" //nolint:gosec // a fake hash is the scenario

const werkzeugConsole = `<!doctype html>
<html lang=en>
  <head>
    <title>Console // Werkzeug Debugger</title>
    <link rel="stylesheet" href="?__debugger__=yes&amp;cmd=resource&amp;f=style.css">
    <script>
      var CONSOLE_MODE = true,
          EVALEX = true,
          EVALEX_TRUSTED = false,
          SECRET = "xenonFakeSecret00000";
    </script>
  </head>
  <body style="background-color: #fff">
    <div class="debugger">
<h1>Interactive Console</h1>
<div class="explanation">
In this console you can execute Python expressions in the context of the
application.  The initial namespace was created by the debugger automatically.
</div>
<div class="console"><div class="inner">The Console requires JavaScript.</div></div>
    </div>
  </body>
</html>
`

const actuatorIndex = `{"_links":{"self":{"href":"/actuator","templated":false},` +
	`"health":{"href":"/actuator/health","templated":false},` +
	`"env":{"href":"/actuator/env","templated":false},` +
	`"heapdump":{"href":"/actuator/heapdump","templated":false},` +
	`"mappings":{"href":"/actuator/mappings","templated":false}}}`

const actuatorEnv = `{"activeProfiles":["production"],"propertySources":[{"name":"applicationConfig: [classpath:/application.properties]",` +
	`"properties":{"spring.datasource.url":{"value":"jdbc:mysql://127.0.0.1/xenon"},"spring.datasource.password":{"value":"******"}}}]}`

const symfonyProfiler = `<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Symfony Profiler</title></head>
<body><div id="summary"><h2>Profile search results</h2>
<table><tr><th>Token</th><th>IP</th><th>Method</th><th>URL</th></tr>
<tr><td>a1b2c3</td><td>203.0.113.10</td><td>GET</td><td>/account</td></tr></table></div>
<div class="sf-toolbar"></div></body></html>
`

func jsonText(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}
