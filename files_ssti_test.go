package xenon

import (
	"net/url"
	"testing"
)

func TestTraversalAndSSTI(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/download?file=brochure.pdf"), 200, "%PDF-1.4")
	must(t, get(t, srv, "/download?file=../../../../etc/passwd"), 200, "root:x:0:0:")
	must(t, get(t, srv, "/safe/download?file=../../../../etc/passwd"), 404)
	must(t, get(t, srv, "/safe/download?file=pricing.pdf"), 200, "%PDF-1.4")

	must(t, get(t, srv, "/preview?name="+url.QueryEscape("{{ 1234*5678 }}")), 200, "7006652")
	r := get(t, srv, "/safe/preview?name="+url.QueryEscape("{{ 1234*5678 }}"))
	must(t, r, 200, "{{ 1234*5678 }}")
	mustNot(t, r, "7006652")
	must(t, post(t, srv, "/letter", url.Values{"greeting": {"${1234*5678}"}}), 200, "7006652")
}
