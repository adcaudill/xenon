package xenon

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func q(v string) string { return url.QueryEscape(v) }

func TestBlindUser(t *testing.T) {
	srv := newServer(t)
	profile, missing := "Alice Anderson", "No such user"

	must(t, get(t, srv, "/user?name=alice"), 200, profile)
	must(t, get(t, srv, "/user?name=nobody"), 200, missing)

	// Errors are swallowed: no database error text, just "not found".
	for _, v := range []string{"alice'", `alice"`, "alice' AND", "alice')"} {
		r := get(t, srv, "/user?name="+q(v))
		must(t, r, 200, missing)
		mustNot(t, r, "SQL", "syntax")
	}

	// Boolean-based.
	for v, want := range map[string]string{
		"alice' AND '7'='7":         profile,
		"alice' AND '7'='8":         missing,
		"alice' AND 7=7-- -":        profile,
		"alice' AND 7=8#":           missing,
		"nobody' OR '1'='1":         profile,
		"alice' AND 1=1 AND '2'='2": profile,
	} {
		must(t, get(t, srv, "/user?name="+q(v)), 200, want)
	}

	// Time-based, only when the username matches (AND short-circuits).
	if r := get(t, srv, "/user?name="+q("alice' AND SLEEP(5)-- -")); r.elapsed < 250*time.Millisecond {
		t.Errorf("SLEEP on matching row took %v", r.elapsed)
	}
	if r := get(t, srv, "/user?name="+q("nobody' AND SLEEP(5)-- -")); r.elapsed > 200*time.Millisecond {
		t.Errorf("SLEEP on non-matching row took %v", r.elapsed)
	}

	// Safe twin: literal match only.
	must(t, get(t, srv, "/safe/user?name=alice"), 200, profile)
	must(t, get(t, srv, "/safe/user?name="+q("alice' AND '1'='1")), 200, missing)
	if r := get(t, srv, "/safe/user?name="+q("alice' AND SLEEP(5)-- -")); r.elapsed > 200*time.Millisecond {
		t.Errorf("safe user slept %v", r.elapsed)
	}
}

func TestTrackTimeOnly(t *testing.T) {
	srv := newServer(t)
	base := get(t, srv, "/track?ref=home")
	if base.status != 200 || base.header.Get("Content-Type") != "image/gif" {
		t.Fatalf("pixel: %d %s", base.status, base.header.Get("Content-Type"))
	}
	for _, v := range []string{"home'", "home' AND '1'='2", "x' OR 1=1-- -"} {
		if r := get(t, srv, "/track?ref="+q(v)); r.body != base.body || r.status != 200 {
			t.Errorf("%q changed the response", v)
		}
	}
	slow := []string{"home' AND SLEEP(5) AND '1'='1", "home'+SLEEP(5)+'", "home' OR SLEEP(5)) -- "}
	for _, v := range slow {
		if r := get(t, srv, "/track?ref="+q(v)); r.elapsed < 250*time.Millisecond {
			t.Errorf("%q: elapsed %v, want delay", v, r.elapsed)
		}
	}
	// SLEEP inside the string literal is just text.
	if r := get(t, srv, "/track?ref="+q("home AND SLEEP(5)")); r.elapsed > 200*time.Millisecond {
		t.Errorf("SLEEP inside a string literal slept %v", r.elapsed)
	}
	// Invalid SQL in an INSERT ... VALUES context never runs.
	if r := get(t, srv, "/track?ref="+q("home' AND SLEEP(5)-- -")); r.elapsed > 200*time.Millisecond {
		t.Errorf("unbalanced payload slept %v", r.elapsed)
	}
	if r := get(t, srv, "/safe/track?ref="+q("home' AND SLEEP(5) AND '1'='1")); r.elapsed > 200*time.Millisecond {
		t.Errorf("safe track slept %v", r.elapsed)
	}
}

func TestBlindLookup(t *testing.T) {
	srv := newServer(t)
	plain := get(t, srv, "/lookup?host=example.com")
	must(t, plain, 200, "Lookup scheduled")
	for _, v := range []string{"example.com;id", "example.com;echo yw'a'b", "$(cat /etc/passwd)"} {
		r := get(t, srv, "/lookup?host="+q(v))
		mustNot(t, r, "uid=", "ywab", "root:x:0:0")
	}
	if r := get(t, srv, "/lookup?host="+q("example.com;sleep 5")); r.elapsed < 250*time.Millisecond {
		t.Errorf("sleep elapsed %v", r.elapsed)
	}
	if r := get(t, srv, "/lookup?host="+q("example.com|sleep 5")); r.elapsed < 250*time.Millisecond {
		t.Errorf("pipe sleep elapsed %v", r.elapsed)
	}
	r := get(t, srv, "/safe/lookup?host="+q("example.com;sleep 5"))
	must(t, r, 200, "Invalid host name")
	if r.elapsed > 200*time.Millisecond {
		t.Errorf("safe lookup slept %v", r.elapsed)
	}
}

func TestXSSContexts(t *testing.T) {
	srv := newServer(t)

	r := get(t, srv, "/card?color="+q(`blue" onmouseover="x`))
	must(t, r, 200, `data-accent="blue" onmouseover="x"`)
	r = get(t, srv, "/card?color="+q(`<b>`))
	must(t, r, 200, `data-accent="&lt;b&gt;"`)
	r = get(t, srv, "/safe/card?color="+q(`blue" onmouseover="x`))
	must(t, r, 200, `data-accent="blue&#34; onmouseover=&#34;x"`)

	r = get(t, srv, "/welcome?ref="+q(`x';alert(1)//`))
	must(t, r, 200, `var referrer = 'x\';alert(1)//';`)
	r = get(t, srv, "/welcome?ref="+q(`</script><b>`))
	must(t, r, 200, `var referrer = '</script><b>';`)
	r = get(t, srv, "/safe/welcome?ref="+q(`</script><b>'`))
	must(t, r, 200, `var referrer = '\x3c/script\x3e\x3cb\x3e\x27';`)
	for _, p := range []string{"/card", "/welcome", "/safe/card", "/safe/welcome"} {
		if get(t, srv, p).header.Get("Content-Security-Policy") == "" {
			t.Errorf("%s missing CSP", p)
		}
	}
}

func TestExposedFiles(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/.git/config"), 200, "[core]", "repositoryformatversion")
	r := get(t, srv, "/.env")
	must(t, r, 200, "DB_PASSWORD=not-a-real-password")
	if !strings.HasPrefix(r.header.Get("Content-Type"), "text/plain") {
		t.Errorf(".env content type %q", r.header.Get("Content-Type"))
	}
}

func TestEchoQuoting(t *testing.T) {
	srv := newServer(t)
	r := post(t, srv, "/ping", url.Values{"target": {`127.0.0.1;echo yw'ab'"cd"ef  x`}})
	must(t, r, 200, "ywabcdef x")
	mustNot(t, r, "yw&#39;ab")
}

func TestShellExpansion(t *testing.T) {
	srv := newServer(t)
	must(t, post(t, srv, "/ping", url.Values{"target": {`127.0.0.1;echo${IFS}yw$((123+456))`}}), 200, "yw579")
	must(t, post(t, srv, "/ping", url.Values{"target": {`$(echo yw$((1+2)))`}}), 200, "ping: yw3:")
	// Stripped and echoed by the safe twin: the numbers, never their sum.
	r := post(t, srv, "/safe/ping", url.Values{"target": {`1;echo yw$((123+456))`}})
	must(t, r, 200, "1echo yw123+456")
	mustNot(t, r, "yw579")
}

func TestAdminAccount(t *testing.T) {
	srv := newServer(t)
	known := post(t, srv, "/login", url.Values{"username": {"admin"}, "password": {"wrong"}})
	if known.elapsed < 50*time.Millisecond {
		t.Errorf("admin should be a known user (timing), took %v", known.elapsed)
	}
}
