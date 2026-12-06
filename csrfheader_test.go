package xenon

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

func TestCSRFHeaderAPIs(t *testing.T) {
	srv := newServer(t)
	page := get(t, srv, "/safe/notices/")
	tok := regexp.MustCompile(`name="csrf-token" content="([^"]+)"`).FindStringSubmatch(page.body)
	if tok == nil || !strings.Contains(page.body, `<div id="root"></div>`) {
		t.Fatalf("/safe/notices/: %s", page.body)
	}
	cookie := strings.Split(page.header.Get("Set-Cookie"), ";")[0]
	post := func(path, header, contentType string) int {
		req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(`{"seen":true}`))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Cookie", cookie)
		if header != "" {
			req.Header.Set("X-CSRF-Token", header)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for _, c := range []struct {
		path, header, ct string
		want             int
	}{
		{"/notices/api/seen", "", "text/plain", 200},
		{"/notices/api/pin", "anything", "application/json", 200},
		{"/notices/api/pin", "", "text/plain", 403},
		{"/safe/notices/api/seen", tok[1], "application/json", 200},
		{"/safe/notices/api/seen", "wrong", "application/json", 403},
		{"/safe/notices/api/seen", "", "text/plain", 403},
	} {
		if got := post(c.path, c.header, c.ct); got != c.want {
			t.Errorf("%s header=%q: %d, want %d", c.path, c.header, got, c.want)
		}
	}
}
