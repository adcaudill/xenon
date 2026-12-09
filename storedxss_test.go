package xenon

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func postNoRedirect(t *testing.T, base, path string, form url.Values) int {
	t.Helper()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.PostForm(base+path, form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestStoredXSSPages(t *testing.T) {
	srv := newServer(t)
	postNoRedirect(t, srv.URL, "/visitors", url.Values{"name": {"<i>n</i>"}, "note": {"<ywtest>"}})
	if r := get(t, srv, "/visitors"); !strings.Contains(r.body, "<ywtest>") || !strings.Contains(r.body, "&lt;i&gt;") ||
		!strings.Contains(r.header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("/visitors: %s", r.body)
	}
	postNoRedirect(t, srv.URL, "/safe/visitors", url.Values{"note": {"<ywtest>"}})
	if r := get(t, srv, "/safe/visitors"); strings.Contains(r.body, "<ywtest>") {
		t.Error("/safe/visitors shows markup")
	}
	postNoRedirect(t, srv.URL, "/nickname", url.Values{"nickname": {`a' x='1`}})
	if r := get(t, srv, "/team"); !strings.Contains(r.body, `title='a' x='1'`) {
		t.Errorf("/team: %s", r.body)
	}
	if s := postNoRedirect(t, srv.URL, "/tickets/preview", url.Values{"subject": {"<ywtick>"}}); s != http.StatusOK {
		t.Errorf("preview: %d", s)
	}
	r := get(t, srv, "/tickets")
	if strings.Contains(r.body, "<ywtick>") {
		t.Error("a preview was listed before it was created")
	}
	postNoRedirect(t, srv.URL, "/ideas", url.Values{"idea": {"<ywidea>"}})
	if r := get(t, srv, "/ideas"); strings.Contains(r.body, "ywidea") {
		t.Error("an idea was shown")
	}
}

func TestEntryListBounded(t *testing.T) {
	var l entryList
	for range maxEntries + 20 {
		l.add(strings.Repeat("x", maxEntryBytes+10))
	}
	if n := len(l.all()); n != maxEntries || len(l.all()[0]) != maxEntryBytes {
		t.Errorf("%d entries of %d bytes", n, len(l.all()[0]))
	}
}
