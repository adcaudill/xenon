package xenon

import (
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

func do(t *testing.T, method, rawURL string, hdr map[string]string) result {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return result{status: resp.StatusCode, body: string(b), header: resp.Header}
}

func TestServerMethods(t *testing.T) {
	srv := newServer(t)
	r := do(t, "TRACE", srv.URL+"/", map[string]string{"X-Marker": "yw123"})
	must(t, r, 200, "TRACE / HTTP/1.1", "X-Marker: yw123")

	r = do(t, "OPTIONS", srv.URL+"/anything", nil)
	if !strings.Contains(r.header.Get("Allow"), "PROPFIND") || r.header.Get("Public") == "" {
		t.Errorf("OPTIONS Allow=%q Public=%q", r.header.Get("Allow"), r.header.Get("Public"))
	}
	must(t, do(t, "PROPFIND", srv.URL+"/", map[string]string{"Depth": "0"}), 207, "<D:multistatus")

	r = get(t, srv, "/definitely-missing")
	must(t, r, 404, "nginx/1.14.0 (Ubuntu)")
}

func TestPassiveHeaders(t *testing.T) {
	srv := newServer(t)
	r := get(t, srv, "/blog")
	for _, h := range []string{"X-Pingback", "Via", "X-Backend-Server"} {
		if r.header.Get(h) == "" {
			t.Errorf("/blog missing %s", h)
		}
	}

	r = get(t, srv, "/legacy/default.aspx")
	if got := r.header.Values("X-Frame-Options"); len(got) != 2 {
		t.Errorf("X-Frame-Options = %v, want two conflicting values", got)
	}
	if r.header.Get("Content-Type") != "text/html" || r.header.Get("X-AspNet-Version") == "" {
		t.Errorf("legacy headers: %v", r.header)
	}
	cookies := strings.Join(r.header.Values("Set-Cookie"), "\n")
	session := ""
	for _, c := range r.header.Values("Set-Cookie") {
		if strings.HasPrefix(c, "ASP.NET_SessionId=") {
			session = c
		}
	}
	if !strings.Contains(cookies, "BIGipServerpool_xenon_web=1677787402.20480.0000") ||
		!strings.Contains(cookies, "NSC_wtfswfs_xfc=ffffffff0907d27945525d5f4f58455e445a4a423660") ||
		!strings.Contains(session, "SameSite=None") || strings.Contains(session, "Secure") {
		t.Errorf("legacy cookies: %s", cookies)
	}

	if get(t, srv, "/api/status").header.Get("X-Runtime") == "" {
		t.Error("missing X-Runtime")
	}
	if ct, ok := get(t, srv, "/legacy/export").header["Content-Type"]; ok {
		t.Errorf("export has Content-Type %v", ct)
	}
	must(t, get(t, srv, "/about"), 200, "10.0.4.12")
}

func TestCORSAndCache(t *testing.T) {
	srv := newServer(t)
	evil := "https://evil.example.net"
	r := do(t, "GET", srv.URL+"/api/profile", map[string]string{"Origin": evil})
	if r.header.Get("Access-Control-Allow-Origin") != evil || r.header.Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("vulnerable CORS: %v", r.header)
	}
	r = do(t, "GET", srv.URL+"/safe/api/profile", map[string]string{"Origin": evil})
	if r.header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("safe CORS allowed %q", r.header.Get("Access-Control-Allow-Origin"))
	}
	if get(t, srv, "/api/public").header.Get("Access-Control-Allow-Origin") != "*" {
		t.Error("public API should allow *")
	}

	r = get(t, srv, "/account")
	if !strings.Contains(r.header.Get("Cache-Control"), "public") || r.header.Get("Set-Cookie") == "" {
		t.Errorf("account: %v", r.header)
	}
	if get(t, srv, "/safe/account").header.Get("Cache-Control") != "no-store" {
		t.Error("safe account must be no-store")
	}
}

func TestGallery(t *testing.T) {
	srv := newServer(t)
	host := strings.TrimPrefix(srv.URL, "http://")
	must(t, get(t, srv, "/gallery"), 200, `src="http://`+host+`/static/app.js"`, "jquery/1.12.4")
	r := get(t, srv, "/safe/gallery")
	must(t, r, 200, `integrity="sha384-`)
	mustNot(t, r, `src="http://`)
	must(t, get(t, srv, "/static/app.js"), 200, "xenon")
	must(t, get(t, srv, "/static/nope.js"), 404)
}

func TestMoreFiles(t *testing.T) {
	srv := newServer(t)
	for path, want := range map[string]string{
		"/.hg/requires":    "revlogv1",
		"/nginx_status":    "Active connections:",
		"/crossdomain.xml": `domain="*"`,
		"/WS_FTP.LOG":      "2003.02.03 13:26 B",
		"/readme.html":     "Version 4.9.8",
		"/elmah.axd":       "Error Log for",
		"/trace.axd":       "Application Trace",
	} {
		must(t, get(t, srv, path), 200, want)
	}
}

func TestSoftwareBanners(t *testing.T) {
	srv := newServer(t)
	if s := get(t, srv, "/wiki").header.Get("Server"); s != "Apache/2.2.34 (Unix) PHP/5.6.40" {
		t.Errorf("wiki Server = %q", s)
	}
	must(t, get(t, srv, "/reports/q3"), 404, "Apache Tomcat/8.5.32")
	must(t, get(t, srv, "/blog"), 200, `content="WordPress 4.9.8"`)
}

func TestErrorScenarios(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/legacy/report.aspx"), 500, "Report.aspx.cs:line 42", "System.NullReferenceException")
	must(t, get(t, srv, "/api/orders"), 500, "Traceback (most recent call last):")
	r := get(t, srv, "/safe/api/orders")
	must(t, r, 500, "internal error")
	mustNot(t, r, "Traceback")
	must(t, get(t, srv, "/calendar?month=5"), 200, "month 5")
	must(t, get(t, srv, "/calendar?month=5'"), 500, "java.lang.NumberFormatException", "CalendarServlet.java:41")
	r = get(t, srv, "/safe/calendar?month=5'")
	must(t, r, 400, "from 1 to 12")
	mustNot(t, r, "java.")
}

func rawHTTP10(t *testing.T, srv string, path string) string {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("GET " + path + " HTTP/1.0\r\nUser-Agent: test\r\n\r\n"))
	b, _ := io.ReadAll(conn)
	return string(b)
}

func TestNoHostLeak(t *testing.T) {
	srv := newServer(t)
	resp := rawHTTP10(t, srv.URL, "/static")
	if !strings.Contains(resp, "301") || !strings.Contains(resp, "Location: http://10.20.30.40/static/") {
		t.Errorf("no-Host /static: %q", resp[:min(len(resp), 200)])
	}
	if resp := rawHTTP10(t, srv.URL, "/"); !strings.Contains(resp, "Content-Location: http://10.20.30.40/index.html") {
		t.Error("no-Host / should carry the internal Content-Location")
	}
	// Normal requests (with Host) never see the internal address.
	r := get(t, srv, "/")
	if strings.Contains(r.header.Get("Content-Location"), "10.20.30.40") {
		t.Error("internal address leaked to a normal request")
	}
}

func TestVendorScript(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/blog"), 200, `<script src="/static/js/vendor.js">`)
	must(t, get(t, srv, "/static/js/vendor.js"), 200, "/*! jQuery v1.8.3")
}

func TestTLSUpgrade(t *testing.T) {
	srv := newServer(t)
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: xenon\r\nUpgrade: TLS/1.0\r\nConnection: Upgrade\r\n\r\n")
	b, _ := io.ReadAll(conn)
	if !strings.HasPrefix(string(b), "HTTP/1.1 101 Switching Protocols\r\n") {
		t.Errorf("response: %q", b)
	}
	// Without the upgrade headers, / is the ordinary home page.
	must(t, do(t, "GET", srv.URL+"/", map[string]string{"Upgrade": "websocket"}), 200)
}

func TestOpenRedirect(t *testing.T) {
	srv := newServer(t)
	for _, c := range []struct{ path, want string }{
		{"/go?url=https://x.invalid/", "https://x.invalid/"},
		{"/go?url=//x.test/", "//x.test/"},
		{"/go?url=/%5Cx.example/", `/\x.example/`},
		{"/go?url=https://real-site.com/", "/"},
		{"/go?url=/blog", "/blog"},
		{"/safe/go?url=https://x.invalid/", "/"},
		{"/safe/go?url=//x.invalid/", "/"},
		{"/safe/go?url=/blog", "/blog"},
	} {
		r := do(t, "GET", srv.URL+c.path, nil)
		if r.status != 302 || r.header.Get("Location") != c.want {
			t.Errorf("%s: %d %q, want %q", c.path, r.status, r.header.Get("Location"), c.want)
		}
	}
}

func TestDOMWelcome(t *testing.T) {
	srv := newServer(t)
	r := do(t, "GET", srv.URL+"/dom/welcome", nil)
	must(t, r, 200, ".innerHTML = ")
	if csp := r.header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'sha256-") {
		t.Errorf("CSP %q", csp)
	}
	must(t, do(t, "GET", srv.URL+"/safe/dom/welcome", nil), 200, ".textContent = ")
}

func TestPromoCSP(t *testing.T) {
	srv := newServer(t)
	r := do(t, "GET", srv.URL+"/promo", nil)
	if r.header.Get("Content-Security-Policy") != weakPromoCSP {
		t.Errorf("CSP %q", r.header.Get("Content-Security-Policy"))
	}
	a := do(t, "GET", srv.URL+"/safe/promo", nil).header.Get("Content-Security-Policy")
	b := do(t, "GET", srv.URL+"/safe/promo", nil).header.Get("Content-Security-Policy")
	if a == b || !strings.Contains(a, "'strict-dynamic'") {
		t.Errorf("the nonce must change: %q, %q", a, b)
	}
}

func TestSPA(t *testing.T) {
	srv := newServer(t)
	for _, p := range []string{"/spa/", "/spa/login", "/safe/spa/catalog"} {
		r := do(t, "GET", srv.URL+p, nil)
		must(t, r, 200, `<div id="root"></div>`, "/static/app.js")
		mustNot(t, r, "<form")
	}
	must(t, do(t, "GET", srv.URL+"/spa/static/app.js", nil), 200, `action: base + "/session"`)
	post := func(path, user string) result {
		resp, err := http.PostForm(srv.URL+path, map[string][]string{"username": {user}, "password": {"x"}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return result{status: resp.StatusCode, body: string(b)}
	}
	if a, b := post("/spa/session", "admin").body, post("/spa/session", "nobody-here").body; a == b {
		t.Error("the vulnerable app must tell users apart")
	}
	if a, b := post("/safe/spa/session", "admin").body, post("/safe/spa/session", "nobody-here").body; a != b {
		t.Error("the safe app must not")
	}
}

func TestSPAAPI(t *testing.T) {
	srv := newServer(t)
	client := map[string]string{"X-Widgets-Client": "web"}
	must(t, do(t, "GET", srv.URL+"/spa/api/products?category=widgets'", client), 500, "SQL syntax")
	must(t, do(t, "GET", srv.URL+"/spa/api/products?category=widgets''", client), 200, "Widget")
	must(t, do(t, "GET", srv.URL+"/spa/api/products?category=widgets'", nil), 400, "unsupported client")
	must(t, do(t, "GET", srv.URL+"/safe/spa/api/products?category=widgets'", client), 200)
	post := func(path, body string) result {
		req, _ := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Widgets-Client", "web")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return result{status: resp.StatusCode, body: string(b)}
	}
	must(t, post("/spa/api/featured", `{"filter":{"limit":"3'"}}`), 500, "SQL syntax")
	must(t, post("/spa/api/featured", `{"filter":{"limit":3}}`), 200, "Widget")
	must(t, post("/safe/spa/api/featured", `{"filter":{"limit":"3'"}}`), 400, "invalid request")
}

func TestMembersArea(t *testing.T) {
	srv := newServer(t)
	for _, p := range []string{"/members/", "/members/invoice?id=1'"} {
		if r := do(t, "GET", srv.URL+p, nil); r.status != 302 || r.header.Get("Location") != "/login" {
			t.Errorf("%s without a session: %d %s", p, r.status, r.header.Get("Location"))
		}
	}
	resp, err := noRedirect.PostForm(srv.URL+"/login", map[string][]string{"username": {"admin"}, "password": {"admin123"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	var cookie string
	for _, c := range resp.Cookies() {
		if c.Name == "session" {
			cookie = c.Name + "=" + c.Value
		}
	}
	signed := map[string]string{"Cookie": cookie}
	must(t, do(t, "GET", srv.URL+"/members/", signed), 200, "Signed in as admin", "/members/invoice?id=1")
	must(t, do(t, "GET", srv.URL+"/members/invoice?id=1'", signed), 200, "SQL syntax")
	must(t, do(t, "GET", srv.URL+"/safe/members/invoice?id=1'", signed), 400, "Invalid invoice number")
	if r := do(t, "GET", srv.URL+"/members/", map[string]string{"Cookie": "session=forged"}); r.status != 302 {
		t.Error("a forged session must not get in")
	}
}
