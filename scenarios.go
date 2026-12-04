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
		Description: "Known usernames (admin@example.com, test@example.com) take measurably longer to " +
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
