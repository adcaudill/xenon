package xenon

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"html"
	"net/http"
	"strings"
)

// origin returns the scheme and host the request arrived on, so robots.txt
// and sitemaps list URLs a scanner treats as in scope over HTTP and HTTPS.
// The host is escaped for use in XML.
func origin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + html.EscapeString(r.Host)
}

// robots declares the sitemap index, plus one on another host that a
// scanner must not fetch (scenario sitemap). Its rules name the staging
// area, which nothing links to (scenarios sqli-robots-staging and
// sqli-robots-staging-safe), a missing /admin/, and a wildcard rule.
func (a *app) robots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	//nolint:gosec // only the request host (escaped) is interpolated
	fmt.Fprintf(w, `User-agent: *
Disallow: /admin/
Disallow: /staging/
Disallow: /safe/staging/
Disallow: /*.bak$

Sitemap: %s/sitemap_index.xml
Sitemap: https://cdn.xenon.invalid/sitemap.xml
`, origin(r))
}

// sitemapIndex lists two sitemaps, one of them gzip-compressed.
func (a *app) sitemapIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/xml")
	//nolint:gosec // only the request host (escaped) is interpolated
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>%[1]s/sitemaps/pages.xml</loc></sitemap>
  <sitemap><loc>%[1]s/sitemaps/archive.xml.gz</loc></sitemap>
</sitemapindex>
`, origin(r))
}

// sitemapPages lists pages that are also linked from the home page.
func (a *app) sitemapPages(w http.ResponseWriter, r *http.Request) {
	o := origin(r)
	w.Header().Set("Content-Type", "application/xml")
	//nolint:gosec // only the request host (escaped) is interpolated
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>%[1]s/</loc><changefreq>daily</changefreq></url>
  <url><loc>%[1]s/about</loc></url>
  <url><loc>%[1]s/blog</loc></url>
  <url><loc>%[1]s/wiki</loc></url>
</urlset>
`, o)
}

// sitemapArchive lists the archive pages, which nothing links to: a scanner
// finds them only through the sitemap (scenarios xss-sitemap-archive and
// xss-sitemap-archive-safe).
func (a *app) sitemapArchive(w http.ResponseWriter, r *http.Request) {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	fmt.Fprintf(zw, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>%[1]s/archive/entry?title=Launch+Notes</loc><lastmod>2019-03-01</lastmod></url>
  <url><loc>%[1]s/safe/archive/entry?title=Launch+Notes</loc><lastmod>2019-03-01</lastmod></url>
</urlset>
`, origin(r))
	_ = zw.Close()
	w.Header().Set("Content-Type", "application/x-gzip")
	_, _ = w.Write(b.Bytes())
}

func archiveBody(title string) string {
	return backLink + `<h1>Archive</h1>
<article><h2>` + title + `</h2><p>This entry was retired from the main site in 2019.</p></article>`
}

// archiveEntry reflects the title without encoding (scenario
// xss-sitemap-archive).
func (a *app) archiveEntry(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Archive", archiveBody(r.URL.Query().Get("title")))
}

// safeArchiveEntry encodes the title (scenario xss-sitemap-archive-safe).
func (a *app) safeArchiveEntry(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Archive", archiveBody(html.EscapeString(r.URL.Query().Get("title"))))
}

func stagingBody(base string) string {
	return backLink + `<h1>Staging: Order Lookup</h1>
<p>Pre-release build. Do not share this URL.</p>
<form method="get" action="` + base + `orders">
  <input type="text" name="ref" placeholder="Order reference" />
  <button type="submit">Look up</button>
</form>
<p>Recent: <a href="` + base + `orders?ref=A1001">A1001</a></p>`
}

func (a *app) staging(safe bool) http.HandlerFunc {
	base := "/staging/"
	if safe {
		base = "/safe/staging/"
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "Xenon Staging", stagingBody(base))
	}
}

// stagingOrders simulates: SELECT ... FROM orders WHERE ref = '<ref>'
// (scenario sqli-robots-staging). Doubled quotes are escapes; an unbalanced
// quote produces a MySQL syntax error.
func (a *app) stagingOrders(w http.ResponseWriter, r *http.Request) {
	ref := r.URL.Query().Get("ref")
	body := stagingBody("/staging/")
	if i := strings.IndexByte(ref, '\''); i >= 0 && strings.Count(ref, "'")%2 == 1 {
		body += alertError("MySQL Error:", "You have an error in your SQL syntax; check the manual that corresponds to "+
			"your MySQL server version for the right syntax to use near '"+mysqlNear(ref[i+1:])+"'' at line 1")
	} else {
		body += alertInfo("No results:", "No order matches that reference.")
	}
	render(w, http.StatusOK, "Xenon Staging", body)
}

// safeStagingOrders is the parameterized twin (scenario
// sqli-robots-staging-safe).
func (a *app) safeStagingOrders(w http.ResponseWriter, r *http.Request) {
	ref := html.EscapeString(r.URL.Query().Get("ref"))
	render(w, http.StatusOK, "Xenon Staging", stagingBody("/safe/staging/")+
		alertInfo("No results:", "No order matches &ldquo;"+ref+"&rdquo;."))
}
