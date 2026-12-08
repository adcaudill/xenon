package xenon

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Apache httpd 2.4.48's mod_proxy SSRF (CVE-2021-40438), simulated. /app/ is
// reverse-proxied to a backend application: a query of "unix:", a socket
// path of at least 4,093 characters, "|", and a URL makes the proxy request
// that URL's path instead (scenario apache-proxy-ssrf), as Apache does
// reusing a pooled backend connection. Only URLs on xenon's own host are
// honoured (anything else is a 502), so nothing outside is ever requested.
// The safe twin is 2.4.49: the query is the backend's to ignore.

var (
	udsQuery   = regexp.MustCompile(`^unix:([^|]*)\|(.+)$`)
	appBackend = map[string]string{
		"/":       `<html><body><h1>Customer App</h1><p><a href="PREFIX/status">Status</a></p></body></html>`,
		"/status": `{"status":"ok","version":"3.2.1"}`,
	}
)

func (a *app) proxiedApp(safe bool) http.HandlerFunc {
	prefix := "/app"
	if safe {
		prefix = "/safe/app"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, prefix)
		if m := udsQuery.FindStringSubmatch(r.URL.RawQuery); m != nil && !safe && len(m[1]) >= 4093 {
			u, err := url.Parse(m[2])
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				w.WriteHeader(http.StatusBadGateway)
				fmt.Fprint(w, "Bad Gateway")
				return
			}
			p = strings.TrimPrefix(u.Path, prefix)
		}
		body, ok := appBackend[p]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(body, "{") {
			w.Header().Set("Content-Type", "application/json")
		}
		fmt.Fprint(w, strings.ReplaceAll(body, "PREFIX", prefix))
	}
}
