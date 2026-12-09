package xenon

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
)

func postFile(t *testing.T, base, path, field, name, ctype, content string) int {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	h := map[string][]string{"Content-Disposition": {`form-data; name="` + field + `"; filename="` + name + `"`}, "Content-Type": {ctype}}
	w, _ := mw.CreatePart(h)
	_, _ = w.Write([]byte(content))
	_ = mw.Close()
	resp, err := http.Post(base+path, mw.FormDataContentType(), &b)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestFileUploads(t *testing.T) {
	srv := newServer(t)
	base := srv.URL
	if s := postFile(t, base, "/profile/photo", "photo", "x1.php", "image/gif", "GIF89a<?php /*aaa*/ ?>bbb"); s != 200 {
		t.Fatalf("photo: %d", s)
	}
	if r := get(t, srv, "/media/profile/x1.php"); r.body != "GIF89abbb" {
		t.Errorf("comment-only PHP: %q", r.body)
	}
	postFile(t, base, "/profile/photo", "photo", "x2.php", "image/gif", "<?php echo 1; ?>")
	if r := get(t, srv, "/media/profile/x2.php"); r.status != 403 {
		t.Errorf("other PHP must be refused: %d", r.status)
	}
	if s := postFile(t, base, "/profile/photo", "photo", "x.html", "text/html", "<p>x</p>"); s != 400 {
		t.Errorf("non-image type: %d", s)
	}
	if s := postFile(t, base, "/support/attach", "attachment", "x.phtml", "text/plain", "x"); s != 400 {
		t.Errorf("server extension: %d", s)
	}
	postFile(t, base, "/support/attach", "attachment", "a.html", "text/html", "<!DOCTYPE html><title>t</title><p>m</p>")
	if r := get(t, srv, "/attachments/a.html"); !strings.HasPrefix(r.header.Get("Content-Type"), "text/html") {
		t.Errorf("inert HTML: %q", r.header.Get("Content-Type"))
	}
	postFile(t, base, "/support/attach", "attachment", "b.html", "text/html", "<p onclick=x>m</p>")
	if r := get(t, srv, "/attachments/b.html"); r.header.Get("Content-Disposition") != "attachment" {
		t.Error("HTML with a handler must be a download")
	}
	postFile(t, base, "/safe/support/attach", "attachment", "c.html", "text/html", "<p>m</p>")
	if r := get(t, srv, "/attachments/c.html"); r.status != 404 {
		t.Errorf("the safe twin serves uploads: %d", r.status)
	}
}

func TestFileStoreBounded(t *testing.T) {
	var s fileStore
	for i := range maxStored + 50 {
		s.put(string(rune('a'+i%26))+strings.Repeat("x", i), nil)
	}
	if len(s.files) != maxStored || len(s.order) != maxStored {
		t.Errorf("%d files, %d in order", len(s.files), len(s.order))
	}
}
