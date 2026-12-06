package xenon

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
)

// flight sends a Server Action request whose root chunk is root and whose
// chunk 1 is an empty object.
func flight(t *testing.T, url, root string) (int, string) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	_ = mw.WriteField("1", "{}")
	_ = mw.WriteField("0", root)
	_ = mw.Close()
	req, _ := http.NewRequest("POST", url, &b)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Next-Action", "0123456789abcdef")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestRSC(t *testing.T) {
	srv := newServer(t)
	for _, c := range []struct {
		path, root string
		errors     bool
	}{
		{"/rsc/", `["$1:a:b"]`, true},
		{"/rsc/", `["$1:a"]`, false},
		{"/rsc/", `["$1:constructor:constructor:name:length"]`, false},
		{"/rsc/", `["$1:nope:constructor"]`, true},
		{"/safe/rsc/", `["$1:a:b"]`, false},
		{"/safe/rsc/", `["$1:constructor:constructor:name:length"]`, false},
	} {
		status, body := flight(t, srv.URL+c.path, c.root)
		got := status == http.StatusInternalServerError && strings.Contains(body, `1:E{"digest"`)
		if got != c.errors {
			t.Errorf("%s %s: %d %q, want error=%v", c.path, c.root, status, body, c.errors)
		}
		if !got && status != http.StatusNotFound {
			t.Errorf("%s %s: %d, want 404", c.path, c.root, status)
		}
	}
	r := get(t, srv, "/rsc/")
	if !strings.Contains(r.header.Get("Vary"), "next-router-state-tree") || !strings.Contains(r.body, "self.__next_f.push") {
		t.Errorf("/rsc/ does not look like an App Router page: %v", r.header)
	}
}
