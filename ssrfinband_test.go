package xenon

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestSSRFInband(t *testing.T) {
	h := New(Options{})
	get := func(path string) string {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path, nil)
		req.Host = "xenon.test"
		h.ServeHTTP(w, req)
		return w.Body.String()
	}
	q := url.QueryEscape
	for _, tt := range []struct{ u, want string }{
		{"http://xenon.test/tools/calc?expr=6*7", "Xenon Calculator"},
		{"http://127.0.0.1:8080/tools/calc?expr=6*7", "Xenon Calculator"},
		{"http://localhost/tools/calc", "Xenon Calculator"},
		{"http://169.254.169.254/latest/meta-data/", "ami-launch-index"},
		{"file:///etc/passwd", "root:x:0:0"},
	} {
		if b := get("/tools/fetch?url=" + q(tt.u)); !strings.Contains(b, tt.want) {
			t.Errorf("%s: no %q", tt.u, tt.want)
		}
		if b := get("/safe/tools/fetch?url=" + q(tt.u)); strings.Contains(b, tt.want) {
			t.Errorf("safe %s: %q", tt.u, tt.want)
		}
	}
	if b := get("/tools/fetch?url=" + q("http://example.org/")); !strings.Contains(b, "Nothing to show") {
		t.Errorf("an outside URL: %s", b)
	}
	if b := get("/tools/fetch?url=" + q("http://127.0.0.1/tools/fetch?url=x")); !strings.Contains(b, "Nothing to show") {
		t.Errorf("itself: %s", b)
	}
}
