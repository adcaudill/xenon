package xenon

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPhotoUpload(t *testing.T) {
	srv := newServer(t)
	upload := func(name, ctype, content string, button bool) result {
		t.Helper()
		form := map[string]string{}
		if button {
			form["Upload"] = "Upload"
		}
		return postMultipart(t, srv.URL+"/photos/upload", "image", name, ctype, content, form)
	}
	if r := upload("a.php", "image/png", "<?php /* x */ ?>ok", false); strings.Contains(r.body, "uploaded!") {
		t.Error("stored without the Upload button")
	}
	if r := upload("a.gif", "image/gif", "GIF89a", true); !strings.Contains(r.body, "only accept JPEG or PNG") {
		t.Errorf("a GIF must be refused: %s", r.body)
	}
	if r := upload("a.php", "image/png", "<?php /* x */ ?>ok", true); !strings.Contains(r.body, "../../photos/files/a.php successfully uploaded!") {
		t.Errorf("a .php sent as image/png: %s", r.body)
	}
	if r := get(t, srv, "/photos/files/a.php"); r.body != "ok" {
		t.Errorf("served: %q", r.body)
	}
}

func TestLeave(t *testing.T) {
	srv := newServer(t)
	for target, want := range map[string]string{
		"/blog/welcome":                      "/blog/welcome",
		"https://x.invalid/?/blog/welcome":   "https://x.invalid/?/blog/welcome",
		"https://example.com/?/blog/welcome": "/",
		"https://x.invalid/":                 "",
	} {
		r := get(t, srv, "/leave?to="+url.QueryEscape(target))
		if got := r.header.Get("Location"); got != want {
			t.Errorf("%s: Location %q, want %q (%d)", target, got, want, r.status)
		}
	}
}

func TestConnectivity(t *testing.T) {
	srv := newServer(t)
	plain := post(t, srv, "/tools/connectivity", url.Values{"host": {"example.com"}})
	if plain.elapsed < 250*time.Millisecond {
		t.Errorf("the check's own wait: %v", plain.elapsed)
	}
	slept := post(t, srv, "/tools/connectivity", url.Values{"host": {"example.com;sleep 0.2"}})
	if slept.elapsed-plain.elapsed < 150*time.Millisecond {
		t.Errorf("a sleep adds on top: %v vs %v", slept.elapsed, plain.elapsed)
	}
}

func TestMemberLookupCookie(t *testing.T) {
	srv := newServer(t)
	lookup := func(v string) result {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/directory/lookup/", nil)
		req.Header.Set("Cookie", "member="+v)
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return read(t, resp, time.Now())
	}
	if r := get(t, srv, "/directory/lookup/"); !strings.Contains(r.body, "window.open('/directory/lookup/set'") || strings.Contains(r.body, "Found:") {
		t.Errorf("without the cookie: %s", r.body)
	}
	if r := lookup("alice"); !strings.Contains(r.body, "Alice Anderson") {
		t.Error("alice not found")
	}
	if r := lookup("alice' AND '1'='2"); strings.Contains(r.body, "Alice Anderson") {
		t.Error("a false condition still found alice")
	}
	if r := post(t, srv, "/directory/lookup/set", url.Values{"member": {"bob"}}); !strings.Contains(r.header.Get("Set-Cookie"), "member=bob") {
		t.Errorf("set: %v", r.header)
	}
}

func postMultipart(t *testing.T, target, field, name, ctype, content string, fields map[string]string) result {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	h := map[string][]string{"Content-Disposition": {`form-data; name="` + field + `"; filename="` + name + `"`}, "Content-Type": {ctype}}
	w, _ := mw.CreatePart(h)
	_, _ = w.Write([]byte(content))
	_ = mw.Close()
	start := time.Now()
	resp, err := http.Post(target, mw.FormDataContentType(), &b) //nolint:gosec // the test server's URL
	if err != nil {
		t.Fatal(err)
	}
	return read(t, resp, start)
}
