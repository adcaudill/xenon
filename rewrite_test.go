package xenon

import (
	"strings"
	"testing"
)

func TestDocsDownload(t *testing.T) {
	srv := newServer(t)
	for _, base := range []string{"/docs/download", "/safe/docs/download"} {
		safe := strings.HasPrefix(base, "/safe")
		must(t, get(t, srv, base+"?file=handbook.txt"), 200, "Employee handbook")
		r := get(t, srv, base+"?file=%2e%2e/WEB-INF/web.xml;")
		if strings.Contains(r.body, "<web-app") == safe {
			t.Errorf("%s encoded: %d %s", base, r.status, r.body)
		}
		if r := get(t, srv, base+"?file=../WEB-INF/web.xml;"); r.status != 404 {
			t.Errorf("%s plain dots: %d", base, r.status)
		}
		if r := get(t, srv, base+"?file=%2e%2e/%2e%2e/WEB-INF/web.xml;"); strings.Contains(r.body, "<web-app") {
			t.Errorf("%s two levels up read the descriptor", base)
		}
	}
}
