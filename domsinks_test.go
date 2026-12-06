package xenon

import (
	"strings"
	"testing"
)

func TestDOMSinkPages(t *testing.T) {
	srv := newServer(t)
	for path, want := range map[string]string{
		"/dom/lang": "document.cookie", "/dom/theme": "localStorage.setItem", "/dom/live": "new WebSocket(",
		"/dom/region": "document.domain", "/dom/widget": "innerHTML = e.data", "/safe/dom/widget": "e.origin !== location.origin",
		"/dom/filters": "setPath(filters", "/safe/dom/filters": `"__proto__"`,
	} {
		if r := get(t, srv, path); r.status != 200 || !strings.Contains(r.body, want) {
			t.Errorf("%s: %d, missing %q", path, r.status, want)
		}
	}
}
