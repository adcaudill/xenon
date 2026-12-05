package xenon

import "testing"

func TestConsolesAndSwaggerUI(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/.well-known/security.txt"), 200, "Expires: 2024-01-01")
	must(t, get(t, srv, "/phpmyadmin/"), 200, "<title>phpMyAdmin</title>")
	must(t, get(t, srv, "/script"), 200, "Script Console [Jenkins]")
	must(t, get(t, srv, "/solr/admin/info/system"), 200, `"solr_home"`)
	must(t, get(t, srv, "/rails/info/properties"), 200, "Rails version")
	must(t, get(t, srv, "/shop/"), 404, "DEBUG = True")
	must(t, get(t, srv, "/swagger-ui/"), 200, "swagger-initializer.js")
	must(t, get(t, srv, "/swagger-ui/swagger-initializer.js"), 200, "/partner-api/v1/openapi.json")
	must(t, get(t, srv, "/partner-api/v1/openapi.json"), 200, `"Xenon Partner API"`)
	must(t, get(t, srv, "/partner/v1/lookup?ref=P-100'"), 500, mysqlSyntax)
	r := get(t, srv, "/partner/v1/safe/lookup?ref=P-100'")
	must(t, r, 200)
	mustNot(t, r, mysqlSyntax)
}
