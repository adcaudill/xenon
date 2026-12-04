package xenon

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestRCEScenarios(t *testing.T) {
	srv := newServer(t)
	do := func(method, path, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	jsp := `<% out.print(new StringBuilder("abcdef").reverse()); %>`
	if st, _ := do("PUT", "/reports/t.jsp/", jsp); st != 201 {
		t.Errorf("PUT: %d", st)
	}
	if _, body := do("GET", "/reports/t.jsp", ""); body != "fedcba" {
		t.Errorf("uploaded JSP: %q", body)
	}
	if st, _ := do("PUT", "/safe/reports/t.jsp/", jsp); st != 403 {
		t.Errorf("read-only PUT: %d", st)
	}
	if _, body := do("GET", "/reports/cgi-bin/hello.bat?&ver", ""); !strings.Contains(body, "Microsoft Windows [Version") {
		t.Error("CGI &ver")
	}
	if _, body := do("GET", "/safe/reports/cgi-bin/hello.bat?&ver", ""); strings.Contains(body, "Microsoft Windows") {
		t.Error("safe CGI ran ver")
	}
	q := strings.Repeat("Q", 1770)
	if st, _ := do("GET", "/forum/index.php/PHP%0Ax.php?"+q, ""); st != 502 {
		t.Errorf("FPM crash window: %d", st)
	}
	if st, _ := do("GET", "/forum/index.php/PHP_x.php?"+q, ""); st != 200 {
		t.Errorf("FPM without newline: %d", st)
	}
	if st, _ := do("GET", "/safe/forum/index.php/PHP%0Ax.php?"+q, ""); st != 200 {
		t.Errorf("patched FPM: %d", st)
	}
}
