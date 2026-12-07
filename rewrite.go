package xenon

import (
	"html"
	"net/http"
	"net/url"
	"path"
	"strings"
)

// Tomcat's RewriteValve path traversal (CVE-2025-55752), simulated. The
// /docs/ application rewrites /docs/download?file=X to /docs/files/X
// (RewriteCond %{QUERY_STRING} ^file=(.*)$), dropping path parameters,
// and, like Tomcat 9.0.108 and earlier, normalizes the rewritten path
// before decoding it: "%2e%2e/" passes the check for dot segments, and
// /files/../WEB-INF/web.xml isn't refused as /WEB-INF/ (scenario
// tomcat-rewrite-traversal). The safe twin decodes first, as fixed
// releases do. The descriptor is a fixed, fake one.

const docsWebXML = `<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.0">
  <display-name>Documents</display-name>
  <context-param><param-name>storage.password</param-name><param-value>xenon-fake-0000</param-value></context-param>
</web-app>
`

var docsFiles = map[string]string{"/files/handbook.txt": "Employee handbook\n", "/WEB-INF/web.xml": docsWebXML}

func normalizeDots(p string) string {
	if strings.Contains(p, "..") || strings.Contains(p, "/./") {
		return path.Clean(p)
	}
	return p
}

// resolve is where p leads, or false when it climbs above the root (which
// Tomcat refuses).
func resolve(p string) (string, bool) {
	var segs []string
	for _, s := range strings.Split(p, "/") {
		switch s {
		case "", ".":
		case "..":
			if len(segs) == 0 {
				return "", false
			}
			segs = segs[:len(segs)-1]
		default:
			segs = append(segs, s)
		}
	}
	return "/" + strings.Join(segs, "/"), true
}

func (a *app) docsDownload(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		file, _, _ := strings.Cut(strings.TrimPrefix(r.URL.RawQuery, "file="), "&")
		if file == "" {
			render(w, http.StatusOK, "Documents", backLink+`<h1>Documents</h1><p><a href="?file=handbook.txt">Employee handbook</a></p>`)
			return
		}
		p := "/files/" + file
		if i := strings.IndexByte(p, ';'); i >= 0 {
			p = p[:i]
		}
		if safe {
			d, _ := url.PathUnescape(p)
			p = normalizeDots(d)
		} else {
			p, _ = url.PathUnescape(normalizeDots(p))
		}
		if strings.HasPrefix(strings.ToUpper(p), "/WEB-INF") || strings.HasPrefix(strings.ToUpper(p), "/META-INF") {
			tomcatError(w, http.StatusNotFound, "Not Found", "The requested resource is not available")
			return
		}
		target, ok := resolve(p)
		if !ok {
			tomcatError(w, http.StatusInternalServerError, "Internal Server Error", "The server encountered an unexpected condition")
			return
		}
		body, ok := docsFiles[target]
		if !ok {
			tomcatError(w, http.StatusNotFound, "Not Found", "The requested resource ["+html.EscapeString(r.URL.Path)+"] is not available")
			return
		}
		if strings.HasSuffix(p, ".xml") {
			w.Header().Set("Content-Type", "application/xml")
		} else {
			w.Header().Set("Content-Type", "text/plain")
		}
		_, _ = w.Write([]byte(body))
	}
}

// reportsWebXML is the /reports/ application's (fake) deployment
// descriptor.
const reportsWebXML = `<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="3.1">
  <display-name>Reports</display-name>
  <context-param><param-name>reports.db.password</param-name><param-value>xenon-fake-1111</param-value></context-param>
</web-app>
`

var reportsFiles = map[string]string{"/attachments/q3.txt": "Q3 summary\n", "/WEB-INF/web.xml": reportsWebXML}

// reportsAttachment serves /reports/attachments/ + name, resolved as
// ServletContext.getResourceAsStream does: anywhere in the application,
// WEB-INF included, but not above its root (scenario
// java-webinf-traversal). The safe twin keeps only the base name.
func (a *app) reportsAttachment(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if name == "" {
			render(w, http.StatusOK, "Attachments", backLink+`<h1>Attachments</h1><p><a href="?name=q3.txt">Q3 summary</a></p>`)
			return
		}
		if safe {
			name = path.Base(name)
		}
		target, ok := resolve("/attachments/" + name)
		body, found := reportsFiles[target]
		if !ok || !found {
			tomcatError(w, http.StatusNotFound, "Not Found", "The requested resource is not available")
			return
		}
		w.Header().Set("Content-Type", "text/plain;charset=UTF-8")
		_, _ = w.Write([]byte(body))
	}
}
