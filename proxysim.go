package xenon

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// The proxy scenarios simulate, server-wide, a front end that is also an
// open forward proxy (scenario open-proxy: absolute-URL requests and
// CONNECT tunnels for other hosts) and one that routes by the Host header
// (scenario host-routing). Neither fetches anything: they answer only for
// the hosts a scanner proves them with, from canned pages (IANA's example
// domain, CERN's first website, a fake cloud metadata index), and pass any
// other host to Options.Lookup, as the lookup a real proxy would make.

const (
	cannedExample = "<!doctype html><html><head><title>Example Domain</title></head><body><div><h1>Example Domain</h1>" +
		"<p>This domain is for use in illustrative examples in documents.</p></div></body></html>"
	cannedCERN = "<html><head></head><body><header><title>http://info.cern.ch</title></header>" +
		"<h1>http://info.cern.ch - home of the first website</h1></body></html>"
)

// cannedFetch is what a proxy fetching host and path would get, if xenon
// has it.
func cannedFetch(host, path string) (string, bool) {
	switch strings.ToLower(host) {
	case "example.com":
		return cannedExample, true
	case "info.cern.ch":
		return cannedCERN, true
	case "169.254.169.254":
		if path == "/latest/meta-data/" {
			return fakeMetadataIndex, true
		}
	}
	return "", false
}

// proxied answers a request a proxy or a Host-routing front end would pass
// to another host, and reports whether it did.
func (a *app) proxied(w http.ResponseWriter, r *http.Request) bool {
	if !a.opts.Proxy {
		return false
	}
	switch {
	case r.Method == http.MethodConnect:
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		a.tunnel(w, host)
		return true
	case r.URL.IsAbs() && r.URL.Host != "":
		host := r.URL.Hostname()
		if body, ok := cannedFetch(host, r.URL.Path); ok {
			_, _ = fmt.Fprint(w, body)
			return true
		}
		a.reportLookup(host)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return true
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if body, ok := cannedFetch(host, r.URL.Path); ok {
		_, _ = fmt.Fprint(w, body)
		return true
	}
	return false
}

// tunnel agrees to a CONNECT and answers the one request sent through it
// from the canned pages.
func (a *app) tunnel(w http.ResponseWriter, host string) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = buf.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
	_ = buf.Flush()
	req, err := http.ReadRequest(bufio.NewReader(buf))
	if err != nil {
		return
	}
	body, ok := cannedFetch(host, req.URL.Path)
	status := "200 OK"
	if !ok {
		a.reportLookup(host)
		body, status = "Bad Gateway", "502 Bad Gateway"
	}
	_, _ = fmt.Fprintf(buf, "HTTP/1.1 %s\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
	_ = buf.Flush()
}

// legacyRates simulates a CGI page whose HTTP client takes HTTP_PROXY (the
// request's Proxy header, under CGI) as its proxy for fetching exchange
// rates (scenario httpoxy).
func (a *app) legacyRates(w http.ResponseWriter, r *http.Request) {
	rates := "updated"
	if p := r.Header.Get("Proxy"); p != "" {
		if u, err := urlHost(p); err == nil {
			a.reportLookup(u)
			rates = "unavailable"
		}
	}
	render(w, http.StatusOK, "Xenon Rates", backLink+"<h1>Exchange rates</h1><p>Rates: "+rates+"</p>")
}

// safeLegacyRates ignores the Proxy header, as patched CGI does.
func (a *app) safeLegacyRates(w http.ResponseWriter, r *http.Request) {
	render(w, http.StatusOK, "Xenon Rates", backLink+"<h1>Exchange rates</h1><p>Rates: updated</p>")
}

// blogPost simulates a blog whose link checker fetches the page a visitor
// came from (scenario ssrf-header-referer).
func (a *app) blogPost(w http.ResponseWriter, r *http.Request) {
	if ref := r.Header.Get("Referer"); strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") {
		if h, err := urlHost(ref); err == nil {
			a.reportLookup(h)
		}
	}
	render(w, http.StatusOK, "Xenon Blog", backLink+"<h1>Blog</h1><p>Welcome to the blog.</p>")
}

// safeBlogPost checks no links.
func (a *app) safeBlogPost(w http.ResponseWriter, r *http.Request) {
	render(w, http.StatusOK, "Xenon Blog", backLink+"<h1>Blog</h1><p>Welcome to the blog.</p>")
}

// urlHost is the host a URL names.
func urlHost(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("no host in %q", raw)
	}
	return u.Hostname(), nil
}
