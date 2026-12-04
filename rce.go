package xenon

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

// Simulations of three remote code execution flaws. Nothing is executed:
// xenon recognizes the scanners' harmless probes and answers as a
// vulnerable server would.

// uploadStore holds JSP files PUT into /reports/ (scenario tomcat-put-rce).
type uploadStore struct {
	mu    sync.Mutex
	files map[string]string
}

var jspPrint = regexp.MustCompile(`out\.print\(new StringBuilder\("([^"]*)"\)\.reverse\(\)\)`)

// reportsPut stores a JSP when the name ends in ".jsp/" (CVE-2017-12617's
// trailing slash bypass of the DefaultServlet's .jsp check). Other PUTs
// are refused.
func (a *app) reportsPut(w http.ResponseWriter, r *http.Request) {
	name, ok := strings.CutSuffix(r.URL.Path, ".jsp/")
	if !ok {
		tomcatError(w, http.StatusForbidden, "Forbidden", "Access to the specified resource has been forbidden.")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	a.jspUploads.mu.Lock()
	a.jspUploads.files[name+".jsp"] = string(body)
	a.jspUploads.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
}

// uploadedJSP "runs" an uploaded JSP: it only understands the scanner's
// print-a-reversed-string probe.
func (a *app) uploadedJSP(w http.ResponseWriter, r *http.Request) bool {
	a.jspUploads.mu.Lock()
	src, ok := a.jspUploads.files[r.URL.Path]
	a.jspUploads.mu.Unlock()
	if !ok {
		return false
	}
	w.Header().Set("Content-Type", "text/html;charset=ISO-8859-1")
	if m := jspPrint.FindStringSubmatch(src); m != nil {
		r := []rune(m[1])
		for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
			r[i], r[j] = r[j], r[i]
		}
		_, _ = w.Write([]byte(string(r)))
	}
	return true
}

// safeReportsPut is a DefaultServlet with readonly=true (scenario
// tomcat-put-rce-safe).
func (a *app) safeReportsPut(w http.ResponseWriter, _ *http.Request) {
	tomcatError(w, http.StatusForbidden, "Forbidden", "Access to the specified resource has been forbidden.")
}

// helloBat is a CGI batch script; with enableCmdLineArguments, an argument
// starting with "&" runs another command (scenario tomcat-cgi-rce). Only
// "ver" is simulated.
func helloBat(vulnerable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("Hello from the reports CGI.\r\n"))
		if vulnerable && strings.HasPrefix(r.URL.RawQuery, "&") && strings.Contains(strings.ToLower(r.URL.RawQuery), "ver") {
			_, _ = w.Write([]byte("\r\nMicrosoft Windows [Version 10.0.17763.1879]\r\n"))
		}
	}
}

// forum is a PHP page behind nginx and PHP-FPM. With a newline in
// PATH_INFO, query strings of 1765-1775 bytes crash the worker and nginx
// answers 502 (scenario php-fpm-cve-2019-11043).
func forum(vulnerable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.16.1")
		w.Header().Set("X-Powered-By", "PHP/7.3.10")
		qsl := len(r.URL.RawQuery)
		if vulnerable && strings.Contains(r.URL.Path, "\n") && qsl >= 1765 && qsl <= 1775 {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = fmt.Fprint(w, "<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n<body>\r\n"+
				"<center><h1>502 Bad Gateway</h1></center>\r\n<hr><center>nginx/1.16.1</center>\r\n</body>\r\n</html>\r\n")
			return
		}
		render(w, http.StatusOK, "Xenon Forum", backLink+`<h1>Forum</h1><p>No new posts.</p>`)
	}
}

// safeReports is a second Tomcat application (custom 404s are not used).
func (a *app) safeReports(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html;charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="en"><head><title>HTTP Status 404 – Not Found</title></head><body>`+
		`<h1>HTTP Status 404 – Not Found</h1><hr class="line" /><p><b>Message</b> %s</p>`+
		`<hr class="line" /><h3>Apache Tomcat/8.5.32</h3></body></html>`, html.EscapeString(r.URL.Path))
}
