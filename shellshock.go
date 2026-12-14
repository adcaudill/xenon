package xenon

import (
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Shellshock (CVE-2014-6271), simulated: a CGI status script under a bash
// from before its 2014 patches, which runs the commands after a function
// definition in any request header (scenario shellshock-cgi). Nothing
// runs: only the scanners' probe, echo yw$((a*b)) after "() { :; };", is
// answered, with the product; a lookup in such a header is passed to
// Options.Lookup.

var (
	echoProduct = regexp.MustCompile(`echo yw\$\(\((\d{1,6})\*(\d{1,6})\)\)`)
	lookupHost  = regexp.MustCompile(`(?:nslookup|ping -c 1|curl -s http://)\s*([a-z0-9.-]{1,200})`)
)

const statusPage = "<html><head><title>Status</title></head><body><h1>Status</h1><p>All systems normal.</p></body></html>\n"

func (a *app) legacyStatusCGI(w http.ResponseWriter, r *http.Request) {
	var out strings.Builder
	for _, vs := range r.Header {
		v := vs[0]
		if !strings.HasPrefix(v, "() { :; };") {
			continue
		}
		if m := echoProduct.FindStringSubmatch(v); m != nil {
			x, _ := strconv.Atoi(m[1])
			y, _ := strconv.Atoi(m[2])
			fmt.Fprintf(&out, "yw%d\n", x*y)
		}
		if m := lookupHost.FindStringSubmatch(v); m != nil {
			a.reportLookup(m[1])
		}
	}
	if out.Len() > 0 {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprint(w, out.String()+statusPage)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprint(w, statusPage)
}

// safeLegacyStatusCGI runs under a patched bash.
func (a *app) safeLegacyStatusCGI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprint(w, statusPage)
}

// Text4Shell (CVE-2022-42889), simulated: a Java search page formatting its
// heading with Commons Text 1.9's interpolator (scenario text4shell). Only
// the url and dns lookups' hosts are acted on: passed to Options.Lookup.

var text4ShellLookup = regexp.MustCompile(`\$\{(?:url:UTF-8:https?://|dns:(?:address\|)?)([a-z0-9.-]{1,200})`)

func (a *app) javaSearch(vulnerable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: newSessionID(), Path: r.URL.Path[:strings.LastIndex(r.URL.Path, "/")+1], HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		q := r.URL.Query().Get("q")
		if q == "" {
			q = "shoes"
		}
		if m := text4ShellLookup.FindStringSubmatch(q); vulnerable && m != nil {
			a.reportLookup(m[1])
			q = ""
		}
		render(w, http.StatusOK, "Xenon Search", backLink+"<h1>Results for "+html.EscapeString(q)+"</h1><p>No products found.</p>")
	}
}
