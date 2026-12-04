package xenon

import (
	"encoding/json"
	"net/http"
)

// Scenario describes one simulated behavior. Vulnerable scenarios should be
// detected by a scanner; safe ones (Vulnerable == false) implement the same
// feature correctly and should produce no finding of that class.
type Scenario struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Class       string `json:"class"` // sqli, xss, cmdi, user-enum, cookie, info-disclosure
	CWE         int    `json:"cwe,omitempty"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Parameter   string `json:"parameter,omitempty"`
	In          string `json:"in,omitempty"` // query, body-form
	Vulnerable  bool   `json:"vulnerable"`
	Twin        string `json:"twin,omitempty"` // ID of the counterpart scenario
	Linked      bool   `json:"linked"`         // reachable by crawling from /
	Description string `json:"description"`
}

// Scenarios returns every scenario xenon simulates. The list is also served
// at /.well-known/xenon/scenarios.json (not linked from any page).
func Scenarios() []Scenario {
	return append([]Scenario(nil), scenarios...)
}

var scenarios = []Scenario{
	{
		ID: "cookie-flags", Title: "Cookies with missing security attributes", Class: "cookie", CWE: 614,
		Method: "GET", Path: "/", Vulnerable: true, Linked: true,
		Description: "The home page sets ten cookies covering combinations of Secure, HttpOnly, SameSite, " +
			"Max-Age, Path, and Domain. bare_cookie, httponly_cookie, secure_cookie, and " +
			"secure_httponly_cookie lack SameSite; bare_cookie and secure_cookie lack HttpOnly; " +
			"bare_cookie and httponly_cookie lack Secure.",
	},
	{
		ID: "sqli-error-search", Title: "SQL injection (error-based, POST)", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/search", Parameter: "query", In: "body-form", Vulnerable: true,
		Twin: "sqli-search-safe", Linked: true,
		Description: "A quote in the search term produces a MySQL syntax error.",
	},
	{
		ID: "sqli-search-safe", Title: "Search with parameterized query", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/safe/search", Parameter: "query", In: "body-form",
		Twin: "sqli-error-search", Linked: true,
		Description: "Quotes are handled correctly; no database error is ever returned.",
	},
	{
		ID: "sqli-product", Title: "SQL injection (numeric, GET)", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/product", Parameter: "id", In: "query", Vulnerable: true,
		Twin: "sqli-product-safe", Linked: true,
		Description: "The id is concatenated into a numeric WHERE clause. Quotes produce a syntax error, " +
			"other non-numeric input an unknown-column error; 'AND n=n' / 'AND n=m' conditions change " +
			"the response (boolean-based); SLEEP(n) delays the response (time-based, capped).",
	},
	{
		ID: "sqli-product-safe", Title: "Product lookup with validated id", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/safe/product", Parameter: "id", In: "query",
		Twin: "sqli-product", Linked: true,
		Description: "Non-numeric ids are rejected with a 400 response.",
	},
	{
		ID: "xss-reflected-greet", Title: "Reflected cross-site scripting", Class: "xss", CWE: 79,
		Method: "GET", Path: "/greet", Parameter: "name", In: "query", Vulnerable: true,
		Twin: "xss-greet-safe", Linked: true,
		Description: "The name is reflected into HTML without encoding. A Content-Security-Policy " +
			"blocking all scripts keeps the reflection from executing in browsers.",
	},
	{
		ID: "xss-greet-safe", Title: "Greeting with HTML encoding", Class: "xss", CWE: 79,
		Method: "GET", Path: "/safe/greet", Parameter: "name", In: "query",
		Twin: "xss-reflected-greet", Linked: true,
		Description: "The name is HTML-encoded before being reflected.",
	},
	{
		ID: "cmdi-ping", Title: "OS command injection", Class: "cmdi", CWE: 78,
		Method: "POST", Path: "/ping", Parameter: "target", In: "body-form", Vulnerable: true,
		Twin: "cmdi-ping-safe", Linked: true,
		Description: "Shell operators (; | & && || ` $()) in the target produce simulated output for " +
			"common commands (id, whoami, uname -a, cat /etc/passwd, ls, echo, env, ...); sleep n " +
			"delays the response (capped).",
	},
	{
		ID: "cmdi-ping-safe", Title: "Ping with strict input validation", Class: "cmdi", CWE: 78,
		Method: "POST", Path: "/safe/ping", Parameter: "target", In: "body-form",
		Twin: "cmdi-ping", Linked: true,
		Description: "Only literal IPv4 addresses are accepted.",
	},
	{
		ID: "user-enum-login-timing", Title: "Login timing side-channel", Class: "user-enum", CWE: 208,
		Method: "POST", Path: "/login", Parameter: "username", In: "body-form", Vulnerable: true,
		Twin: "user-enum-login-safe", Linked: true,
		Description: "Known usernames (admin, admin@example.com, test@example.com) take measurably longer to " +
			"reject. Successful login sets a session cookie without the Secure flag.",
	},
	{
		ID: "user-enum-login-safe", Title: "Login with uniform timing", Class: "user-enum", CWE: 208,
		Method: "POST", Path: "/safe/login", Parameter: "username", In: "body-form",
		Twin: "user-enum-login-timing", Linked: true,
		Description: "All failed logins take the same time and return the same message.",
	},
	{
		ID: "user-enum-reset", Title: "Password reset account enumeration", Class: "user-enum", CWE: 204,
		Method: "POST", Path: "/reset", Parameter: "username", In: "body-form", Vulnerable: true,
		Twin: "user-enum-reset-safe", Linked: true,
		Description: "Unknown users get 'User not found'; known users get a different message and a delay.",
	},
	{
		ID: "user-enum-reset-safe", Title: "Password reset with uniform response", Class: "user-enum", CWE: 204,
		Method: "POST", Path: "/safe/reset", Parameter: "username", In: "body-form",
		Twin: "user-enum-reset", Linked: true,
		Description: "Every request gets the same message with the same timing.",
	},
	{
		ID: "xss-reflected-attr", Title: "Reflected XSS (attribute context)", Class: "xss", CWE: 79,
		Method: "GET", Path: "/card", Parameter: "color", In: "query", Vulnerable: true,
		Twin: "xss-reflected-attr-safe", Linked: true,
		Description: "The color is reflected into a double-quoted attribute with < > & encoded but not quotes, " +
			"so a double quote breaks out of the attribute. Script-blocking CSP.",
	},
	{
		ID: "xss-reflected-attr-safe", Title: "Attribute with full HTML encoding", Class: "xss", CWE: 79,
		Method: "GET", Path: "/safe/card", Parameter: "color", In: "query",
		Twin: "xss-reflected-attr", Linked: true,
		Description: "The attribute value is fully HTML-encoded.",
	},
	{
		ID: "xss-reflected-script", Title: "Reflected XSS (script block)", Class: "xss", CWE: 79,
		Method: "GET", Path: "/welcome", Parameter: "ref", In: "query", Vulnerable: true,
		Twin: "xss-reflected-script-safe", Linked: true,
		Description: "The ref is placed in a JavaScript string with quotes backslash-escaped, but </script> " +
			"is not encoded, so the script block can be closed and HTML injected. Script-blocking CSP.",
	},
	{
		ID: "xss-reflected-script-safe", Title: "Script block with full JavaScript escaping", Class: "xss", CWE: 79,
		Method: "GET", Path: "/safe/welcome", Parameter: "ref", In: "query",
		Twin: "xss-reflected-script", Linked: true,
		Description: "The value is escaped with \\xNN sequences for quotes, angle brackets, and ampersands.",
	},
	{
		ID: "sqli-blind-user", Title: "Blind SQL injection (boolean, string context)", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/user", Parameter: "name", In: "query", Vulnerable: true,
		Twin: "sqli-blind-user-safe", Linked: true,
		Description: "SELECT ... WHERE username = '<name>'. Errors are swallowed and render 'No such user', so " +
			"only boolean ('alice' AND '1'='1 vs '1'='2) and time-based (SLEEP) techniques work.",
	},
	{
		ID: "sqli-blind-user-safe", Title: "User lookup with parameterized query", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/safe/user", Parameter: "name", In: "query",
		Twin: "sqli-blind-user", Linked: true,
		Description: "The name is matched literally.",
	},
	{
		ID: "sqli-time-track", Title: "Blind SQL injection (time-based only)", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/track", Parameter: "ref", In: "query", Vulnerable: true,
		Twin: "sqli-time-track-safe", Linked: true,
		Description: "A tracking pixel: INSERT INTO visits (ref) VALUES ('<ref>'). The response never changes; " +
			"syntactically valid SLEEP() payloads (e.g. home' AND SLEEP(n) AND '1'='1) delay it.",
	},
	{
		ID: "sqli-time-track-safe", Title: "Tracking pixel without SQL", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/safe/track", Parameter: "ref", In: "query",
		Twin: "sqli-time-track", Linked: true,
		Description: "Never delays.",
	},
	{
		ID: "cmdi-blind-lookup", Title: "Blind OS command injection", Class: "cmdi", CWE: 78,
		Method: "GET", Path: "/lookup", Parameter: "host", In: "query", Vulnerable: true,
		Twin: "cmdi-blind-lookup-safe", Linked: true,
		Description: "nslookup <host> >/dev/null: output is discarded, so only time-based payloads (sleep n) " +
			"are observable.",
	},
	{
		ID: "cmdi-blind-lookup-safe", Title: "Lookup with host validation", Class: "cmdi", CWE: 78,
		Method: "GET", Path: "/safe/lookup", Parameter: "host", In: "query",
		Twin: "cmdi-blind-lookup", Linked: true,
		Description: "Only valid host names and IPv4 addresses are accepted; nothing is executed.",
	},
	{
		ID: "git-config-exposed", Title: "Git repository metadata exposed", Class: "info-disclosure", CWE: 538,
		Method: "GET", Path: "/.git/config", Vulnerable: true,
		Description: "/.git/config is served (not linked), revealing the repository remote.",
	},
	{
		ID: "env-exposed", Title: "Environment file exposed", Class: "info-disclosure", CWE: 538,
		Method: "GET", Path: "/.env", Vulnerable: true,
		Description: "/.env is served (not linked) with fake database credentials and application key.",
	},
	{
		ID: "phpinfo", Title: "phpinfo() page exposed", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/phpinfo.php", Vulnerable: true,
		Description: "A phpinfo() page, not linked from anywhere, served with X-Powered-By: PHP/5.0.4.",
	},
}

func (a *app) manifest(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(struct {
		Scenarios []Scenario `json:"scenarios"`
	}{scenarios})
}
