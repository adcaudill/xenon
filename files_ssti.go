package xenon

import (
	"html"
	"net/http"
	"path"
	"regexp"
	"strconv"
)

// Path traversal and template injection (scenarios traversal-download,
// ssti-*). Nothing reads real files or evaluates real templates: the
// "file system" is a map, and the "template engine" multiplies integers.

var downloads = map[string]string{
	"/var/www/downloads/brochure.pdf": "%PDF-1.4\n% Xenon product brochure (simulated)\n",
	"/var/www/downloads/pricing.pdf":  "%PDF-1.4\n% Xenon price list (simulated)\n",
	"/etc/passwd":                     fakePasswd,
}

// download joins the file name to the downloads directory without checking
// where the result points (scenario traversal-download).
func (a *app) download(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("file") == "" {
		a.downloads(w, r)
		return
	}
	serveDownload(w, path.Join("/var/www/downloads", r.URL.Query().Get("file")))
}

// safeDownload keeps only the base name.
func (a *app) safeDownload(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("file") == "" {
		a.downloads(w, r)
		return
	}
	serveDownload(w, path.Join("/var/www/downloads", path.Base(r.URL.Query().Get("file"))))
}

func serveDownload(w http.ResponseWriter, name string) {
	body, ok := downloads[name]
	if !ok {
		render(w, http.StatusNotFound, "Download", backLink+"<p>File not found.</p>")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write([]byte(body))
}

func (a *app) downloads(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Downloads", backLink+`<h1>Downloads</h1><ul>
<li><a href="/download?file=brochure.pdf">Product brochure</a></li>
<li><a href="/safe/download?file=pricing.pdf">Price list (safe)</a></li></ul>`)
}

var (
	jinjaProduct      = regexp.MustCompile(`\{\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}\}`)
	freemarkerProduct = regexp.MustCompile(`\$\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}`)
)

// multiply "renders" a template: only integer products are evaluated.
func multiply(re *regexp.Regexp, s string) string {
	return re.ReplaceAllStringFunc(s, func(m string) string {
		sub := re.FindStringSubmatch(m)
		x, _ := strconv.Atoi(sub[1])
		y, _ := strconv.Atoi(sub[2])
		return strconv.Itoa(x * y)
	})
}

// preview builds a Jinja2 template from the name (scenario ssti-preview).
func (a *app) preview(w http.ResponseWriter, r *http.Request) {
	name := html.EscapeString(r.URL.Query().Get("name"))
	render(w, http.StatusOK, "Card Preview", backLink+"<h1>Card preview</h1><p>"+
		multiply(jinjaProduct, "Season's greetings, "+name+"!")+"</p>")
}

// safePreview passes the name to a fixed template as data.
func (a *app) safePreview(w http.ResponseWriter, r *http.Request) {
	name := html.EscapeString(r.URL.Query().Get("name"))
	render(w, http.StatusOK, "Card Preview", backLink+"<h1>Card preview</h1><p>Season's greetings, "+name+"!</p>")
}

func (a *app) letterForm(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Letters", backLink+`<h1>Write a letter</h1>
<form method="post" action="/letter"><input name="greeting" value="Dear customer"><button>Preview</button></form>`)
}

// letterPost builds a FreeMarker template from the greeting (scenario
// ssti-letter).
func (a *app) letterPost(w http.ResponseWriter, r *http.Request) {
	g := html.EscapeString(r.PostFormValue("greeting"))
	render(w, http.StatusOK, "Letters", backLink+"<pre>"+multiply(freemarkerProduct, g+",\n\nThank you for your order.")+"</pre>")
}
