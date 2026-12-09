package xenon

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func newServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(New(Options{TimingDelay: 50 * time.Millisecond, MaxSleep: 300 * time.Millisecond}))
	t.Cleanup(srv.Close)
	return srv
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type result struct {
	status  int
	body    string
	header  http.Header
	elapsed time.Duration
}

func get(t *testing.T, srv *httptest.Server, path string) result {
	t.Helper()
	start := time.Now()
	resp, err := noRedirect.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	return read(t, resp, start)
}

func post(t *testing.T, srv *httptest.Server, path string, form url.Values) result {
	t.Helper()
	start := time.Now()
	resp, err := noRedirect.PostForm(srv.URL+path, form)
	if err != nil {
		t.Fatal(err)
	}
	return read(t, resp, start)
}

func read(t *testing.T, resp *http.Response, start time.Time) result {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return result{resp.StatusCode, string(b), resp.Header, time.Since(start)}
}

func must(t *testing.T, r result, status int, contains ...string) {
	t.Helper()
	if r.status != status {
		t.Errorf("status = %d, want %d", r.status, status)
	}
	for _, c := range contains {
		if !strings.Contains(r.body, c) {
			t.Errorf("body missing %q", c)
		}
	}
}

func mustNot(t *testing.T, r result, absent ...string) {
	t.Helper()
	for _, c := range absent {
		if strings.Contains(r.body, c) {
			t.Errorf("body unexpectedly contains %q", c)
		}
	}
}

const mysqlSyntax = "You have an error in your SQL syntax"

func TestHomeCookies(t *testing.T) {
	srv := newServer(t)
	r := get(t, srv, "/")
	must(t, r, 200, "Xenon Vulnerability Simulation Service", "Adam Caudill")

	got := map[string]string{}
	for _, c := range r.header.Values("Set-Cookie") {
		name, _, _ := strings.Cut(c, "=")
		got[name] = c
	}
	if len(got) != 10 {
		t.Fatalf("got %d cookies: %v", len(got), got)
	}
	if c := got["bare_cookie"]; strings.Contains(c, "Secure") || strings.Contains(c, "HttpOnly") || strings.Contains(c, "SameSite") {
		t.Errorf("bare_cookie has attributes: %s", c)
	}
	for name, want := range map[string]string{
		"strict_cookie":   "SameSite=Strict",
		"none_cookie":     "SameSite=None",
		"expiring_cookie": "Max-Age=3600",
		"domain_cookie":   "Domain=xenon.example.com",
	} {
		if !strings.Contains(got[name], want) {
			t.Errorf("%s = %q, want %s", name, got[name], want)
		}
	}
	if get(t, srv, "/nope").status != 404 {
		t.Error("unknown path should 404")
	}
}

func TestSearch(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/search"), 200, `<form method="post" action="/search">`)
	must(t, post(t, srv, "/search", url.Values{"query": {"x' OR 1=1"}}), 200, mysqlSyntax, "near ' OR 1=1%'' at line 1")
	r := post(t, srv, "/search", url.Values{"query": {"it''s"}})
	mustNot(t, r, mysqlSyntax)
	r = post(t, srv, "/search", url.Values{"query": {"plain"}})
	must(t, r, 200, "User Error")
	mustNot(t, r, mysqlSyntax)

	r = post(t, srv, "/safe/search", url.Values{"query": {"x'<b>"}})
	must(t, r, 200, "No results", "x&#39;&lt;b&gt;")
	mustNot(t, r, mysqlSyntax, "<b>")
}

func TestProduct(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/product?id=1"), 200, "Xenon Lamp")
	must(t, get(t, srv, "/product?id=99"), 200, "No product matches")
	must(t, get(t, srv, "/product?id=1'"), 200, mysqlSyntax, "MySQL Error 1064")
	must(t, get(t, srv, "/product?id=abc"), 200, "Unknown column 'abc' in 'where clause'", "MySQL Error 1054")
	must(t, get(t, srv, "/product?id=1)"), 200, mysqlSyntax)

	// Boolean-based.
	must(t, get(t, srv, "/product?id="+url.QueryEscape("2 AND 1=1")), 200, "Noble Gas Sampler")
	must(t, get(t, srv, "/product?id="+url.QueryEscape("2 AND 1=2-- -")), 200, "No product matches")
	must(t, get(t, srv, "/product?id="+url.QueryEscape("99 OR 1=1")), 200, "Xenon Lamp")

	// Time-based, capped by MaxSleep (300ms in tests).
	r := get(t, srv, "/product?id="+url.QueryEscape("1 AND SLEEP(5)"))
	if r.elapsed < 250*time.Millisecond || r.elapsed > 2*time.Second {
		t.Errorf("SLEEP elapsed = %v", r.elapsed)
	}

	r = get(t, srv, "/safe/product?id=1'")
	must(t, r, 400, "Invalid product ID")
	mustNot(t, r, "MySQL")
	must(t, get(t, srv, "/safe/product?id=2"), 200, "Noble Gas Sampler")
	if r := get(t, srv, "/safe/product?id="+url.QueryEscape("1 AND SLEEP(5)")); r.elapsed > 200*time.Millisecond {
		t.Errorf("safe product slept %v", r.elapsed)
	}
}

func TestGreet(t *testing.T) {
	srv := newServer(t)
	payload := `<script>alert(1)</script>`
	r := get(t, srv, "/greet?name="+url.QueryEscape(payload))
	must(t, r, 200, "Hello, "+payload+"!")
	if r.header.Get("Content-Security-Policy") == "" {
		t.Error("vulnerable greet must send a script-blocking CSP")
	}
	r = get(t, srv, "/safe/greet?name="+url.QueryEscape(payload))
	must(t, r, 200, "Hello, &lt;script&gt;alert(1)&lt;/script&gt;!")
	mustNot(t, r, payload)
}

func TestPing(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/ping"), 200, "Ping Tool", "Enter IPv4 address", "<form")

	tests := []struct {
		target string
		want   []string
	}{
		{"", []string{"Target address required"}},
		{"127.0.0.1", []string{"PING 127.0.0.1", "64 bytes from 127.0.0.1", "ping statistics"}},
		{"::1", []string{"Network is unreachable"}},
		{"2001:db8::1", []string{"Network is unreachable"}},
		{"example.com", []string{"example.com: Temporary failure in name resolution"}},
		{"not valid!", []string{"Name or service not known"}},
		{"127.0.0.1;id", []string{"PING 127.0.0.1", "uid=1000(xenon) gid=1000(xenon)"}},
		{"127.0.0.1 | whoami", []string{"xenon"}},
		{"127.0.0.1 && pwd", []string{"/home/xenon/app"}},
		{"127.0.0.1 || uname -a", []string{"Linux xenon-server"}},
		{"127.0.0.1&cat /etc/passwd", []string{"root:x:0:0:root:/root:/bin/bash", "xenon:x:1000:1000:"}},
		{"127.0.0.1;cat /etc/shadow", []string{"cat: /etc/shadow: Permission denied"}},
		{"127.0.0.1;cat flag.txt", []string{"flag{this_is_a_simulated_flag_not_real}"}},
		{"127.0.0.1;ls", []string{"total 24", ".bashrc"}},
		{"127.0.0.1;ls -la /home/xenon", []string{"total 24"}},
		{"127.0.0.1;ls /nowhere", []string{"ls: cannot access &#39;/nowhere&#39;"}},
		{"127.0.0.1;ps aux", []string{"USER         PID"}},
		{"127.0.0.1;env", []string{"HOME=/home/xenon"}},
		{"127.0.0.1;echo 'xenon-marker-42'", []string{"xenon-marker-42"}},
		{"127.0.0.1;bogus", []string{"sh: 1: bogus: not found"}},
		{"$(whoami)", []string{"ping: xenon: Name or service not known"}},
		{"`id`", []string{"ping: uid=1000(xenon)"}},
		{"127.0.0.1;echo <b>", []string{"&lt;b&gt;"}},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			must(t, post(t, srv, "/ping", url.Values{"target": {tt.target}}), 200, tt.want...)
		})
	}

	r := post(t, srv, "/ping", url.Values{"target": {"127.0.0.1;sleep 5"}})
	if r.elapsed < 250*time.Millisecond || r.elapsed > 2*time.Second {
		t.Errorf("sleep elapsed = %v", r.elapsed)
	}

	r = post(t, srv, "/safe/ping", url.Values{"target": {"127.0.0.1;id"}})
	must(t, r, 200, "valid IPv4 address", "not 127.0.0.1id.")
	mustNot(t, r, "uid=", "PING")
	must(t, post(t, srv, "/safe/ping", url.Values{"target": {"10.0.0.1"}}), 200, "PING 10.0.0.1")
}

func TestLogin(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/login"), 200, `name="username"`, `name="password"`, `href="/reset"`)

	r := post(t, srv, "/login", url.Values{"username": {"admin@example.com"}, "password": {"admin"}})
	if r.status != 302 || r.header.Get("Location") != "/" {
		t.Errorf("valid login: %d %s", r.status, r.header.Get("Location"))
	}
	if c := r.header.Get("Set-Cookie"); !strings.Contains(c, "session=") || !strings.Contains(c, "HttpOnly") || strings.Contains(c, "Secure") {
		t.Errorf("session cookie = %q", c)
	}

	known := post(t, srv, "/login", url.Values{"username": {"test@example.com"}, "password": {"wrong"}})
	unknown := post(t, srv, "/login", url.Values{"username": {"nobody@example.com"}, "password": {"wrong"}})
	must(t, known, 401, "Invalid username or password")
	must(t, unknown, 401, "Invalid username or password")
	if known.elapsed < 50*time.Millisecond || unknown.elapsed > 40*time.Millisecond {
		t.Errorf("timing oracle missing: known %v, unknown %v", known.elapsed, unknown.elapsed)
	}

	unknown = post(t, srv, "/safe/login", url.Values{"username": {"nobody@example.com"}, "password": {"x"}})
	must(t, unknown, 401, "Invalid username or password")
	if unknown.elapsed < 50*time.Millisecond {
		t.Errorf("safe login should take uniform time, took %v", unknown.elapsed)
	}
	r = post(t, srv, "/safe/login", url.Values{"username": {"admin@example.com"}, "password": {"admin"}})
	if r.status != 302 || !strings.Contains(r.header.Get("Set-Cookie"), "Secure") {
		t.Errorf("safe login: %d %q", r.status, r.header.Get("Set-Cookie"))
	}
}

func TestReset(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/reset"), 200, "Reset Password")

	known := post(t, srv, "/reset", url.Values{"username": {"admin@example.com"}})
	unknown := post(t, srv, "/reset", url.Values{"username": {"nobody@example.com"}})
	must(t, known, 200, "Reset Requested")
	must(t, unknown, 200, "User not found")
	if known.elapsed < 50*time.Millisecond {
		t.Errorf("known user reset took %v", known.elapsed)
	}

	a := post(t, srv, "/safe/reset", url.Values{"username": {"admin@example.com"}})
	b := post(t, srv, "/safe/reset", url.Values{"username": {"nobody@example.com"}})
	if a.body != b.body || b.elapsed < 50*time.Millisecond {
		t.Error("safe reset must respond identically with uniform timing")
	}
}

func TestPhpinfo(t *testing.T) {
	srv := newServer(t)
	r := get(t, srv, "/phpinfo.php")
	must(t, r, 200, "phpinfo")
	if r.header.Get("X-Powered-By") != "PHP/5.0.4" {
		t.Errorf("X-Powered-By = %q", r.header.Get("X-Powered-By"))
	}
}

var hrefRe = regexp.MustCompile(`(?:href|src)="([^"]+)"`)

func TestManifest(t *testing.T) {
	srv := newServer(t)
	r := get(t, srv, "/.well-known/xenon/scenarios.json")
	var m struct{ Scenarios []Scenario }
	if err := json.Unmarshal([]byte(r.body), &m); err != nil || len(m.Scenarios) != len(Scenarios()) {
		t.Fatalf("manifest: %v (%d scenarios)", err, len(m.Scenarios))
	}

	// Crawl same-origin links from the home page.
	linked := map[string]bool{"/": true}
	queue := []string{"/"}
	for len(queue) > 0 {
		page := queue[0]
		queue = queue[1:]
		for _, mm := range hrefRe.FindAllStringSubmatch(get(t, srv, page).body, -1) {
			u, err := url.Parse(mm[1])
			if err != nil || u.Host != "" || !strings.HasPrefix(u.Path, "/") || linked[u.Path] { // relative: /handbook/'s script
				continue
			}
			linked[u.Path] = true
			queue = append(queue, u.RequestURI())
		}
	}

	byID := map[string]Scenario{}
	for _, s := range Scenarios() {
		if _, dup := byID[s.ID]; dup {
			t.Errorf("duplicate scenario %s", s.ID)
		}
		byID[s.ID] = s
	}
	for _, s := range Scenarios() {
		if s.Twin != "" {
			tw, ok := byID[s.Twin]
			if !ok || tw.Twin != s.ID || tw.Vulnerable == s.Vulnerable || tw.Class != s.Class {
				t.Errorf("%s: twin %s is not a matching counterpart", s.ID, s.Twin)
			}
		}
		// Linked scenarios, and only those, are reachable by crawling from /.
		if s.Linked != linked[s.Path] {
			t.Errorf("%s: linked=%v but reachable by crawling=%v", s.ID, s.Linked, linked[s.Path])
		}
		var st int
		switch s.Method {
		case "GET":
			st = get(t, srv, s.Path).status
		case "POST":
			st = post(t, srv, s.Path, url.Values{s.Parameter: {"x"}}).status
		default:
			req, _ := http.NewRequest(s.Method, srv.URL+s.Path, nil)
			resp, err := noRedirect.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			st = resp.StatusCode
		}
		notFound := map[string]bool{"error-page-version": true, "software-nginx-error-page": true, "software-tomcat-error-page": true,
			"django-debug": true}
		// Error scenarios respond with errors by design; reachability is
		// what matters.
		if strings.HasPrefix(s.ID, "error-") && s.ID != "error-page-version" {
			if st == 404 || st == 405 {
				t.Errorf("%s: %s %s = %d", s.ID, s.Method, s.Path, st)
			}
			continue
		}
		wantStatus := !notFound[s.ID]
		if (st == 404 || st == 405) == wantStatus {
			t.Errorf("%s: %s %s = %d", s.ID, s.Method, s.Path, st)
		}
	}
}
