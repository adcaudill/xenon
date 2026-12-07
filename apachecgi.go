package xenon

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Apache httpd 2.4.49's path traversal (CVE-2021-41773), simulated, with
// mod_cgi: from /cgi-bin/, ".%2e/" climbs out of the alias, and a POST to
// /bin/sh "runs" its body (scenario apache-cgi-traversal). Nothing runs:
// only the scanners' probe, echo yw$((a+b)), is answered, with the sum.
// Anything else reached that way is "run" too, and fails (500), as a
// non-script does under mod_cgi. 2.4.50's "%%32%65" can't be simulated:
// Go's server refuses the malformed escape first. No Server header: the
// rest of the site's stack (nginx pages among them) must stay possible.

var echoSum = regexp.MustCompile(`echo yw\$\(\((\d{1,6})\+(\d{1,6})\)\)`)

func apacheError(w http.ResponseWriter, status int, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=iso-8859-1")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>%d %s</title>\n</head><body>\n"+
		"<h1>%s</h1>\n<p>%s</p>\n</body></html>\n", status, title, title, msg)
}

func (a *app) cgiBin(w http.ResponseWriter, r *http.Request) {
	raw := r.RequestURI
	if !strings.HasPrefix(raw, "/cgi-bin/.%2e/") {
		apacheError(w, http.StatusForbidden, "Forbidden", "You don't have permission to access this resource.")
		return
	}
	if r.Method == http.MethodPost && strings.HasSuffix(raw, "/bin/sh") {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		if m := echoSum.FindStringSubmatch(string(b)); m != nil {
			x, _ := strconv.Atoi(m[1])
			y, _ := strconv.Atoi(m[2])
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintf(w, "yw%d\n", x+y)
			return
		}
	}
	apacheError(w, http.StatusInternalServerError, "Internal Server Error",
		"The server encountered an internal error or misconfiguration and was unable to complete your request.")
}
