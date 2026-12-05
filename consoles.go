package xenon

import (
	"html"
	"net/http"
	"strings"
)

// Administration consoles, framework debug pages, security.txt, and a
// Swagger UI (scenarios admin-*, jenkins-script-console, solr-admin,
// rails-info, django-debug, security-txt-expired, swagger-ui-spec,
// api-sqli-swagger-ui). Every page is static: no console runs anything.

const securityTxt = `# Xenon's security contact (expired: scenario security-txt-expired)
Contact: mailto:security@xenon.example
Expires: 2024-01-01T00:00:00Z
Preferred-Languages: en
`

const phpMyAdminLogin = `<!DOCTYPE HTML><html lang="en" dir="ltr"><head><title>phpMyAdmin</title></head>
<body><form method="post" action="index.php" name="login_form"><input type="text" name="pma_username" id="input_username">
<input type="password" name="pma_password" id="input_password"><input value="Go" type="submit" id="input_go"></form></body></html>
`

const jenkinsScriptConsole = `<!DOCTYPE html><html><head><title>Script Console [Jenkins]</title></head>
<body><h1>Script Console</h1><p>Type in an arbitrary Groovy script and execute it on the server.</p>
<form><textarea name="script"></textarea><button disabled>Run (disabled in xenon)</button></form></body></html>
`

const solrSystemInfo = `{"responseHeader":{"status":0,"QTime":3},"mode":"std","solr_home":"/var/solr/data",` +
	`"lucene":{"solr-spec-version":"8.2.0","lucene-spec-version":"8.2.0"},"jvm":{"version":"11.0.4"}}`

const railsInfo = `<!DOCTYPE html><html><head><title>Ruby on Rails: Welcome aboard</title></head><body>
<table><tr><td>Rails version</td><td>5.2.3</td></tr><tr><td>Ruby version</td><td>2.6.3-p62 (x86_64-linux)</td></tr>
<tr><td>Environment</td><td>development</td></tr></table></body></html>
`

const djangoDebug404 = `<!DOCTYPE html><html lang="en"><head><title>Page not found at /shop/</title></head><body>
<div id="summary"><h1>Page not found <span>(404)</span></h1></div>
<div id="info"><p>Using the URLconf defined in <code>xenon_shop.urls</code>, Django tried these URL patterns, in this order:</p>
<ol><li>admin/</li><li>api/</li></ol></div>
<div id="explanation"><p>You're seeing this error because you have <code>DEBUG = True</code> in your Django settings file.</p></div>
</body></html>
`

func (a *app) djangoShop(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(djangoDebug404))
}

const swaggerUIPage = `<!DOCTYPE html><html lang="en"><head><title>Swagger UI</title>
<link rel="stylesheet" type="text/css" href="/swagger-ui/swagger-ui.css"></head>
<body><div id="swagger-ui"></div>
<script src="/swagger-ui/swagger-initializer.js" charset="UTF-8"></script></body></html>
`

const swaggerInitializer = `window.onload = function() {
  window.ui = SwaggerUIBundle({
    url: "/partner-api/v1/openapi.json",
    dom_id: '#swagger-ui',
    deepLinking: true
  });
};
`

// partnerSpec is reachable only through the Swagger UI's initializer
// (scenario swagger-ui-spec).
const partnerSpec = `{"openapi": "3.0.1", "info": {"title": "Xenon Partner API", "version": "1.0"},
 "servers": [{"url": "/partner/v1"}],
 "paths": {
  "/lookup": {"get": {"parameters": [{"name": "ref", "in": "query", "required": true, "schema": {"type": "string", "example": "P-100"}}],
    "responses": {"200": {"description": "The partner"}}}},
  "/safe/lookup": {"get": {"parameters": [{"name": "ref", "in": "query", "required": true, "schema": {"type": "string", "example": "P-100"}}],
    "responses": {"200": {"description": "The partner"}}}}
 }}
`

// partnerLookup quotes the reference into SQL (scenario api-sqli-swagger-ui).
func (a *app) partnerLookup(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ref := r.URL.Query().Get("ref")
		if i := strings.IndexByte(ref, '\''); !safe && i >= 0 && strings.Count(ref, "'")%2 == 1 {
			jsonError(w, http.StatusInternalServerError, mysqlSyntaxError(ref[i:]+"'"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"partner":"` + html.EscapeString("Acme Supply") + `"}`))
	}
}
