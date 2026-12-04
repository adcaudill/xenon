package xenon

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestTomcatScenarios(t *testing.T) {
	srv := newServer(t)
	do := func(method, path string, set func(*http.Request)) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, nil)
		if set != nil {
			set(req)
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b := new(strings.Builder)
		_, _ = io.Copy(b, resp.Body)
		return resp.StatusCode, b.String()
	}
	if st, body := do("YAWAST", "/", nil); st != 501 || !strings.Contains(body, "Apache Tomcat/9.0.31") {
		t.Errorf("unknown verb: %d", st)
	}
	if st, body := do("GET", "/", func(r *http.Request) { r.Header.Set("Accept", "application/pkcs8") }); st != 406 || !strings.Contains(body, "Apache Tomcat/9.0.31") {
		t.Errorf("406: %d", st)
	}
	login := func(user, pass string) int {
		st, _ := do("GET", "/manager/html", func(r *http.Request) { r.SetBasicAuth(user, pass) })
		return st
	}
	if st := login("tomcat", "s3cret"); st != 200 {
		t.Errorf("valid login: %d", st)
	}
	for range 5 {
		login("tomcat", "wrong")
	}
	if st := login("tomcat", "s3cret"); st != 401 {
		t.Errorf("after five failures the user should be locked: %d", st)
	}
}
