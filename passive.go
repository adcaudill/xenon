package xenon

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httputil"
	"strings"
)

// Server-wide misconfigurations: TRACE echo, a permissive OPTIONS response,
// WebDAV PROPFIND, and an nginx-style error page that discloses the version.

const allowedMethods = "GET, HEAD, POST, PUT, DELETE, OPTIONS, TRACE, PROPFIND"

// internalAddr is the server's simulated private address.
const internalAddr = "10.20.30.40"

// internalDirs are directories that redirect to add a trailing slash.
var internalDirs = map[string]bool{"/static": true, "/legacy": true, "/api": true, "/reports": true, "/safe": true}

// server wraps the application with behavior that applies to every path
// (scenarios trace-enabled, options-methods, webdav-enabled, tls-upgrade).
func (a *app) server(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Requests for other hosts: an open proxy's and a Host-routing front
		// end's (scenarios open-proxy, host-routing).
		if a.proxied(w, r) {
			return
		}
		// Legacy HTTP/1.0 clients may omit Host; like IIS behind a load
		// balancer, xenon then builds absolute URLs from its internal address
		// (scenario internal-ip-no-host).
		if r.Host == "" && r.ProtoMajor == 1 && r.ProtoMinor == 0 && r.Method == http.MethodGet {
			if internalDirs[r.URL.Path] {
				w.Header().Set("Location", "http://"+internalAddr+r.URL.Path+"/")
				w.WriteHeader(http.StatusMovedPermanently)
				return
			}
			if r.URL.Path == "/" {
				w.Header().Set("Content-Location", "http://"+internalAddr+"/index.html")
			}
		}
		// Behind the nginx front end, a Tomcat answers requests nginx passes
		// through unchanged: unknown verbs and unsatisfiable Accept headers
		// get Tomcat's default error pages (scenario tomcat-version-probes).
		// Like Apache with "SSLEngine optional", the HTTP port offers an
		// in-band upgrade to TLS (RFC 2817) when asked: the precondition for
		// the Opossum attack (scenario tls-upgrade). Xenon answers 101 and
		// closes the connection, with no TLS behind it.
		if strings.HasPrefix(r.Header.Get("Upgrade"), "TLS/") && strings.EqualFold(r.Header.Get("Connection"), "Upgrade") {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, buf, err := hj.Hijack(); err == nil {
					_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: TLS/1.0, HTTP/1.1\r\nConnection: Upgrade\r\n\r\n")
					_ = buf.Flush()
					_ = conn.Close()
					return
				}
			}
		}
		if !knownMethods[r.Method] {
			tomcatError(w, http.StatusNotImplemented, "Not Implemented", "The server does not support the functionality required to fulfill the request.")
			return
		}
		if r.Header.Get("Accept") == "application/pkcs8" {
			tomcatError(w, http.StatusNotAcceptable, "Not Acceptable", "The target resource does not have a current representation that would be acceptable to the user agent.")
			return
		}
		switch r.Method {
		case http.MethodTrace:
			dump, err := httputil.DumpRequest(r, true)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "message/http")
			_, _ = w.Write(dump) //nolint:gosec // TRACE echo is the scenario; served as message/http
			return
		case http.MethodOptions:
			w.Header().Set("Allow", allowedMethods)
			w.Header().Set("Public", allowedMethods)
			w.Header().Set("DAV", "1,2")
			w.WriteHeader(http.StatusOK)
			return
		case "PROPFIND":
			w.Header().Set("Content-Type", `application/xml; charset="utf-8"`)
			w.WriteHeader(http.StatusMultiStatus)
			fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>%s</D:href>
    <D:propstat>
      <D:prop><D:resourcetype><D:collection/></D:resourcetype><D:getlastmodified>Tue, 10 Dec 2024 14:32:00 GMT</D:getlastmodified></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>
`, html.EscapeString(r.URL.Path))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// notFound mimics nginx's default error page, version included
// (scenario error-page-version).
func notFound(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n" +
		"<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.14.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n"))
}

// blog is a WordPress-style page behind Varnish (scenarios
// header-x-pingback, header-via, header-x-backend-server).
func (a *app) blog(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Pingback", "http://"+r.Host+"/xmlrpc.php")
	w.Header().Set("Via", "1.1 varnish (Varnish/6.0)")
	w.Header().Set("X-Backend-Server", "web-02.xenon.internal")
	render(w, http.StatusOK, "Xenon Blog", `<meta name="generator" content="WordPress 4.9.8" />`+
		`<link rel="stylesheet" href="/blog/wp-content/themes/twentyseventeen/style.css" />`+
		`<script src="/static/js/vendor.js"></script>`+backLink+`
<h1>Xenon Blog</h1>
<article><h2>Noble gases and you</h2><p>Posted on December 10, 2024 by admin</p>
<p>Xenon is a colorless, dense, odorless noble gas found in Earth's atmosphere in trace amounts.</p></article>`)
}

// legacyPage is an old ASP.NET page with several header problems
// (scenarios header-aspnet-version, header-duplicate-xfo,
// header-x-xss-protection, header-charset-missing, cookie-samesite-none-insecure,
// cookie-bigip, NetScaler too).
func (a *app) legacyPage(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("X-AspNet-Version", "4.0.30319")
	h.Set("X-AspNetMvc-Version", "5.2")
	h.Set("X-Powered-By", "ASP.NET")
	h.Add("X-Frame-Options", "SAMEORIGIN")
	h.Add("X-Frame-Options", "ALLOW-FROM https://partner.example.com")
	h.Set("X-XSS-Protection", "1; mode=block")
	h.Set("Content-Type", "text/html")
	// Raw headers: BIG-IP persistence cookie encoding 10.1.1.100:80, a
	// NetScaler one encoding 10.15.204.104:80 for virtual server
	// "vserver_web", and a SameSite=None session cookie without Secure.
	h.Add("Set-Cookie", "BIGipServerpool_xenon_web=1677787402.20480.0000; path=/")
	h.Add("Set-Cookie", "NSC_wtfswfs_xfc=ffffffff0907d27945525d5f4f58455e445a4a423660; path=/; Secure; HttpOnly; SameSite=Lax")
	h.Add("Set-Cookie", "ASP.NET_SessionId=d41d8cd98f00b204e9800998; path=/; HttpOnly; SameSite=None")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`<html><head><title>Xenon Legacy Portal</title></head><body>
<script src="/legacy/Telerik.Web.UI.WebResource.axd?_TSM_HiddenField_=ctl00_RadScriptManager1_TSM&amp;compress=1"></script>
<h1>Legacy Portal</h1><p>This portal will be retired soon.</p>
<p><a href="/">Back to Home</a></p></body></html>`))
}

// railsStatus is a Rails-style JSON endpoint (scenario header-x-runtime).
func (a *app) railsStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Runtime", "0.012846")
	w.Header().Set("X-Request-Id", "2b0f6c84-4c8e-4c0e-9a77-1f2d0a8b5e01")
	_, _ = w.Write([]byte(`{"status":"ok","version":"2.4.1"}`))
}

// export has no Content-Type at all (scenario header-content-type-missing).
func (a *app) export(w http.ResponseWriter, _ *http.Request) {
	w.Header()["Content-Type"] = nil // prevent net/http from sniffing one
	_, _ = w.Write([]byte("id,name,price\n1,Xenon Lamp,49.00\n2,Noble Gas Sampler,129.00\n"))
}

// about leaks an internal address in a comment (scenario internal-ip).
func (a *app) about(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "About Xenon", backLink+`
<h1>About Xenon</h1>
<p>Xenon simulates vulnerabilities so scanners can be tested safely.</p>
<!-- rendered by app-02 (10.0.4.12) at build 4471 -->`)
}

// apiProfile reflects any Origin with credentials (scenario cors-reflected).
func (a *app) apiProfile(w http.ResponseWriter, r *http.Request) {
	if o := r.Header.Get("Origin"); o != "" {
		w.Header().Set("Access-Control-Allow-Origin", o)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
	w.Header().Set("Vary", "Origin")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(`{"user":"guest","email":"guest@example.com","plan":"free"}`))
}

// safeAPIProfile only allows a fixed origin (scenario cors-reflected-safe).
func (a *app) safeAPIProfile(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") == "https://app.example.com" {
		w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
	w.Header().Set("Vary", "Origin")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(`{"user":"guest","email":"guest@example.com","plan":"free"}`))
}

// apiPublic allows any origin (scenario cors-wildcard).
func (a *app) apiPublic(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte(`{"products":3,"currency":"USD"}`))
}

// account sets a session cookie on a publicly cacheable response
// (scenario cache-session-public).
func (a *app) account(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=3600")
	http.SetCookie(w, &http.Cookie{Name: "account_session", Value: sessionToken(), Path: "/", //nolint:gosec // missing Secure is not this scenario's subject
		HttpOnly: true, SameSite: http.SameSiteLaxMode})
	render(w, http.StatusOK, "My Account", backLink+`<h1>My Account</h1><p>Signed in as guest.</p>`)
}

// safeAccount marks the response private and uncacheable (scenario
// cache-session-public-safe).
func (a *app) safeAccount(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, &http.Cookie{Name: "account_session_safe", Value: sessionToken(), Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode})
	render(w, http.StatusOK, "My Account", backLink+`<h1>My Account (safe)</h1><p>Signed in as guest.</p>`)
}

// gallery loads a script over plain HTTP (mixed content when the page is
// served over HTTPS) and a third-party script without SRI (scenarios
// mixed-content, sri-missing).
func (a *app) gallery(w http.ResponseWriter, r *http.Request) {
	// Served through Cloudflare (scenario waf-cloudflare).
	w.Header().Set("Server", "cloudflare")
	w.Header().Set("CF-RAY", "8f1e2d3c4b5a6978-IAD")
	insecure := "http://" + r.Host
	render(w, http.StatusOK, "Xenon Gallery", backLink+`
<h1>Gallery</h1>
<img src="`+insecure+`/static/logo.svg" alt="Xenon logo" width="64" height="64">
<script src="`+insecure+`/static/app.js"></script>
<script src="https://cdn.example.com/libs/jquery/1.12.4/jquery.min.js"></script>`)
}

// safeGallery uses relative URLs and SRI (scenarios mixed-content-safe,
// sri-missing-safe).
func (a *app) safeGallery(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Xenon Gallery", backLink+`
<h1>Gallery (safe)</h1>
<img src="/static/logo.svg" alt="Xenon logo" width="64" height="64">
<script src="/static/app.js"></script>
<script src="https://cdn.example.com/libs/jquery/3.7.1/jquery.min.js"
  integrity="sha384-1H217gwSVyLSIfaLxHbE7dRb3v4mYCKbpQvzx0cegeju1MVsGrX5xXxAvs/HgeFs" crossorigin="anonymous"></script>`)
}

func (a *app) staticFile(w http.ResponseWriter, r *http.Request) {
	switch strings.TrimPrefix(r.URL.Path, "/static/") {
	case "logo.svg":
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="28" fill="#3a3a7c"/></svg>`))
	case "js/vendor.js":
		// A bundle whose name says nothing; only its banner identifies the
		// (vulnerable) jQuery 1.8.3 inside. The rest is a stub, not jQuery.
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write([]byte("/*! jQuery v1.8.3 jquery.com | jquery.org/license */\n" +
			"(function(window){ window.xenonVendor = { jquery: '1.8.3 (simulated)' }; })(window);\n"))
	case "app.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write([]byte("document.documentElement.dataset.xenon = 'loaded';\n"))
	case "js/":
		// Apache's automatic index (scenario dir-listing-apache).
		w.Header().Set("Content-Type", "text/html;charset=ISO-8859-1")
		_, _ = w.Write([]byte(apacheIndex))
	default:
		notFound(w, r)
	}
}

// wiki is served by an end-of-life Apache and PHP (scenario
// software-unsupported-banner).
func (a *app) wiki(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Server", "Apache/2.2.34 (Unix) PHP/5.6.40")
	w.Header().Set("X-Powered-By", "PHP/5.6.40")
	render(w, http.StatusOK, "Xenon Wiki", backLink+`<h1>Xenon Wiki</h1><p>Welcome to the internal wiki.</p>
<p><a href="/reports/q3">Q3 report</a></p>`)
}

// reports is a Java application whose missing pages show Apache Tomcat's
// default error page (scenario software-tomcat-error-page).
func (a *app) reports(w http.ResponseWriter, r *http.Request) {
	if a.uploadedJSP(w, r) {
		return
	}
	w.Header().Set("Content-Type", "text/html;charset=utf-8")
	w.Header().Set("Content-Language", "en")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte(`<!doctype html><html lang="en"><head><title>HTTP Status 404 – Not Found</title></head><body>` +
		`<h1>HTTP Status 404 – Not Found</h1><hr class="line" /><p><b>Type</b> Status Report</p>` +
		`<p><b>Message</b> ` + html.EscapeString(r.URL.Path) + `</p>` +
		`<p><b>Description</b> The origin server did not find a current representation for the target resource ` +
		`or is not willing to disclose that one exists.</p><hr class="line" /><h3>Apache Tomcat/8.5.32</h3></body></html>`))
}
