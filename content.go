package xenon

import "net/http"

// apacheIndex is Apache's listing of /static/js/ (scenario
// dir-listing-apache).
const apacheIndex = `<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html>
 <head>
  <title>Index of /static/js</title>
 </head>
 <body>
<h1>Index of /static/js</h1>
  <table>
   <tr><th valign="top"><img src="/icons/blank.gif" alt="[ICO]"></th><th><a href="?C=N;O=D">Name</a></th><th><a href="?C=M;O=A">Last modified</a></th><th><a href="?C=S;O=A">Size</a></th></tr>
   <tr><th colspan="4"><hr></th></tr>
<tr><td valign="top"><img src="/icons/back.gif" alt="[PARENTDIR]"></td><td><a href="/static/">Parent Directory</a></td><td>&nbsp;</td><td align="right">  - </td></tr>
<tr><td valign="top"><img src="/icons/text.gif" alt="[TXT]"></td><td><a href="vendor.js">vendor.js</a></td><td align="right">2019-03-01 10:12  </td><td align="right">120 </td></tr>
<tr><td valign="top"><img src="/icons/text.gif" alt="[TXT]"></td><td><a href="vendor.js.map">vendor.js.map</a></td><td align="right">2019-03-01 10:12  </td><td align="right">4.1K</td></tr>
   <tr><th colspan="4"><hr></th></tr>
</table>
<address>Apache/2.2.34 (Unix) Server at xenon Port 80</address>
</body></html>
`

// uploadsIndex is nginx's autoindex of /uploads/, which nothing links to:
// a scanner finds it with a directory wordlist (scenario dir-listing-nginx).
const uploadsIndex = `<html>
<head><title>Index of /uploads/</title></head>
<body>
<h1>Index of /uploads/</h1><hr><pre><a href="../">../</a>
<a href="avatars/">avatars/</a>                                           01-Mar-2019 10:12       -
<a href="invoice-2019-03.pdf">invoice-2019-03.pdf</a>                                01-Mar-2019 10:12    48213
<a href="notes.txt">notes.txt</a>                                          01-Mar-2019 10:12      211
</pre><hr></body>
</html>
`

// debugLog is an application log left in the web root (scenario
// wordlist-file). The contents are fake.
const debugLog = `2019-03-01 10:12:01 DEBUG db: connecting to sql-01.xenon.internal:3306 as app
2019-03-01 10:12:01 DEBUG cache: warmed 412 keys
2019-03-01 10:12:07 WARN  auth: slow login for admin@example.com (812ms)
`

func (a *app) uploads(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/uploads/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(uploadsIndex))
	case "/uploads/notes.txt":
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("Remember to rotate the upload bucket keys.\n"))
	default:
		notFound(w, r)
	}
}

// safeAssets refuses directory listings (scenario dir-listing-safe); its
// readme discusses listings in prose.
func (a *app) safeAssets(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/safe/assets/readme.html":
		render(w, http.StatusOK, "Xenon Assets", backLink+`<h1>About This Folder</h1>
<p>Directory indexes are disabled here. With Apache's <code>Options +Indexes</code>, requesting a folder
returns a page titled "Index of /safe/assets" listing every file.</p>`)
	case "/safe/assets/":
		w.Header().Set("Content-Type", "text/html; charset=iso-8859-1")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head><title>403 Forbidden</title></head><body><h1>Forbidden</h1>
<p>You don't have permission to access /safe/assets/ on this server.</p></body></html>`))
	default:
		notFound(w, r)
	}
}

// oldSite is the previous version of the site, left in /old/ and linked
// from nowhere (scenario wordlist-dir).
func (a *app) oldSite(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Xenon (2015)", `<h1>Xenon</h1><p>This is the 2015 site. The new site is at /.</p>`)
}

// tools is served by an Apache that lists its modules and runtimes,
// several end-of-life (scenario software-apache-modules).
func (a *app) tools(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Server", "Apache/2.4.41 (Unix) OpenSSL/1.1.1d mod_perl/2.0.11 Perl/v5.30.0 mod_wsgi/4.6.8 Python/3.8")
	render(w, http.StatusOK, "Xenon Tools", backLink+`<h1>Internal Tools</h1>
<p>Report generators (mod_perl) and the metrics dashboard (mod_wsgi) live here.</p>
<p><a href="/tools/server-diag.php">Server diagnostics</a></p>`)
}
