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
		ID: "open-redirect", Title: "Open redirect", Class: "redirect", CWE: 601,
		Method: "GET", Path: "/go", Parameter: "url", In: "query", Vulnerable: true,
		Twin: "open-redirect-safe", Linked: true,
		Description: "The url parameter is sent back as the Location header without validation, including " +
			"protocol-relative and backslash forms. To stay harmless, absolute URLs are followed only to " +
			"reserved test domains (.invalid, .test, .example, .localhost); other hosts go to /.",
	},
	{
		ID: "open-redirect-safe", Title: "Redirect limited to same-site paths", Class: "redirect", CWE: 601,
		Method: "GET", Path: "/safe/go", Parameter: "url", In: "query",
		Twin: "open-redirect", Linked: true,
		Description: "Only paths starting with a single slash are followed.",
	},
	{
		ID: "dom-xss", Title: "DOM-based cross-site scripting", Class: "xss", CWE: 79,
		Method: "GET", Path: "/dom/welcome", Parameter: "fragment", In: "fragment", Vulnerable: true,
		Twin: "dom-xss-safe", Linked: true,
		Description: "The page's script writes the decoded URL fragment into the page with innerHTML. A " +
			"Content-Security-Policy allowing only that script (by hash) keeps injected markup from running.",
	},
	{
		ID: "dom-xss-safe", Title: "Fragment written as text", Class: "xss", CWE: 79,
		Method: "GET", Path: "/safe/dom/welcome", Parameter: "fragment", In: "fragment",
		Twin: "dom-xss", Linked: true,
		Description: "The same page, writing the fragment with textContent.",
	},
	{
		ID: "csp-weak", Title: "Weak Content-Security-Policy", Class: "headers", CWE: 693,
		Method: "GET", Path: "/promo", Vulnerable: true, Twin: "csp-strict", Linked: true,
		Description: "The policy allows inline script ('unsafe-inline'), allowlists a public CDN that hosts " +
			"AngularJS (cdnjs.cloudflare.com), writes self without quotes (a host name, not the keyword), and " +
			"sets no base-uri.",
	},
	{
		ID: "csp-strict", Title: "Strict nonce-based Content-Security-Policy", Class: "headers", CWE: 693,
		Method: "GET", Path: "/safe/promo", Twin: "csp-weak", Linked: true,
		Description: "A fresh nonce per response with 'strict-dynamic', object-src 'none', and base-uri 'none'.",
	},
	{
		ID: "spa-user-enum", Title: "User enumeration in a single-page app", Class: "user-enum", CWE: 204,
		Method: "POST", Path: "/spa/session", Parameter: "username", In: "body-form", Vulnerable: true,
		Twin: "spa-user-enum-safe", Linked: false,
		Description: "The Widgets App at /spa/ is client-rendered: every page is an empty shell, and its script " +
			"renders the navigation and the sign-in form. The form posts to /spa/session, which tells unknown " +
			"usernames apart from wrong passwords. Only a scanner that renders the app finds the form.",
	},
	{
		ID: "spa-sqli-api-query", Title: "SQL injection in a single-page app's API (query)", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/spa/api/products", Parameter: "category", In: "query", Vulnerable: true,
		Twin: "spa-sqli-api-query-safe", Linked: false,
		Description: "The Widgets App's script calls this JSON API on load; the category is quoted into SQL, and " +
			"database errors come back in the JSON. The API refuses requests without the app's X-Widgets-Client " +
			"header.",
	},
	{
		ID: "spa-sqli-api-query-safe", Title: "Single-page app API with a parameterized query", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/safe/spa/api/products", Parameter: "category", In: "query",
		Twin: "spa-sqli-api-query", Linked: false,
		Description: "The same API, parameterized.",
	},
	{
		ID: "spa-sqli-api-json", Title: "SQL injection in a single-page app's API (JSON body)", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/spa/api/featured", Parameter: "filter.limit", In: "body-json", Vulnerable: true,
		Twin: "spa-sqli-api-json-safe", Linked: false,
		Description: "The Widgets App posts {\"filter\":{\"limit\":3}} to this API on load; the limit is " +
			"placed in SQL unquoted, and database errors come back in the JSON.",
	},
	{
		ID: "spa-sqli-api-json-safe", Title: "Single-page app API validating its JSON", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/safe/spa/api/featured", Parameter: "filter.limit", In: "body-json",
		Twin: "spa-sqli-api-json", Linked: false,
		Description: "The same API, rejecting a non-numeric limit.",
	},
	{
		ID: "spa-user-enum-safe", Title: "Single-page app sign-in with a generic error", Class: "user-enum", CWE: 204,
		Method: "POST", Path: "/safe/spa/session", Parameter: "username", In: "body-form",
		Twin: "spa-user-enum", Linked: false,
		Description: "The same app at /safe/spa/, answering every failed sign-in the same way.",
	},
	{
		ID: "members-sqli", Title: "SQL injection in the members area (needs sign-in)", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/members/invoice", Parameter: "id", In: "query", Vulnerable: true,
		Twin: "members-sqli-safe", Linked: false,
		Description: "The members area (/members/) needs a session from /login (admin / admin123, for example); " +
			"without one, its pages redirect to /login. The invoice id goes into SQL unquoted. Only an " +
			"authenticated scan reaches it.",
	},
	{
		ID: "members-sqli-safe", Title: "Members area invoice with a validated id", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/safe/members/invoice", Parameter: "id", In: "query",
		Twin: "members-sqli", Linked: false,
		Description: "The same invoice page, rejecting non-numeric ids. Also needs a session.",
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
		Description: "Only literal IPv4 addresses are accepted; shell metacharacters are stripped from anything " +
			"else, which is echoed back in the error, as sanitizers do.",
	},
	{
		ID: "wordpress-wp2shell", Title: "WordPress wp2shell (CVE-2026-63030, CVE-2026-60137)", Class: "wordpress", CWE: 89,
		Method: "POST", Path: "/press/wp-json/batch/v1", Parameter: "author_exclude", Vulnerable: true,
		Twin: "wordpress-wp2shell-safe",
		Description: "A simulated WordPress 7.0.1, version hidden: in wp2shell's nested batch, the request for a " +
			"post answers with the posts list, and author_exclude's condition decides whether it lists the post.",
	},
	{
		ID: "wordpress-wp2shell-safe", Title: "WordPress 7.0.2's batch endpoint", Class: "wordpress", CWE: 89,
		Method: "POST", Path: "/safe/press/wp-json/batch/v1", Parameter: "author_exclude",
		Twin:        "wordpress-wp2shell",
		Description: "Each sub-request runs with its own handler: creating a post is refused.",
	},
	{
		ID: "xpath-staff", Title: "XPath injection", Class: "xpath", CWE: 643,
		Method: "GET", Path: "/staff", Parameter: "name", In: "query", Vulnerable: true,
		Twin: "xpath-staff-safe", Linked: true,
		Description: "A simulated //user[name='<name>']/email: an odd quote shows the JDK's XPath error, and " +
			"' and count(/*)=1 and 'a'='a holds.",
	},
	{
		ID: "xpath-staff-safe", Title: "Staff directory with an XPath variable", Class: "xpath", CWE: 643,
		Method: "GET", Path: "/safe/staff", Parameter: "name", In: "query",
		Twin: "xpath-staff", Linked: true,
		Description: "The name is matched as a value, never as XPath.",
	},
	{
		ID: "xinclude-notes", Title: "XInclude injection", Class: "xinclude", CWE: 91,
		Method: "GET", Path: "/notes", Parameter: "note", In: "query", Vulnerable: true,
		Twin: "xinclude-notes-safe", Linked: true,
		Description: "The note is concatenated into a simulated XML document parsed with XInclude: an include of " +
			"/etc/passwd shows the (simulated) file, character references and CDATA are decoded, and a closing tag is " +
			"a parse error.",
	},
	{
		ID: "xinclude-notes-safe", Title: "Order notes escaped for XML", Class: "xinclude", CWE: 91,
		Method: "GET", Path: "/safe/notes", Parameter: "note", In: "query",
		Twin: "xinclude-notes", Linked: true,
		Description: "The note is escaped before it goes into the document.",
	},
	{
		ID: "xslt-card", Title: "XSLT injection", Class: "xslt", CWE: 91,
		Method: "GET", Path: "/card-preview", Parameter: "greeting", In: "query", Vulnerable: true,
		Twin: "xslt-card-safe", Linked: true,
		Description: "The greeting is concatenated into a simulated XSLT template: xsl:value-of of a product, and " +
			"of system-property('xsl:vendor'), is evaluated.",
	},
	{
		ID: "xslt-card-safe", Title: "Greeting card escaped for XSLT", Class: "xslt", CWE: 91,
		Method: "GET", Path: "/safe/card-preview", Parameter: "greeting", In: "query",
		Twin: "xslt-card", Linked: true,
		Description: "The greeting is escaped before it goes into the stylesheet.",
	},
	{
		ID: "el-spel", Title: "Expression language injection (SpEL)", Class: "el", CWE: 917,
		Method: "GET", Path: "/quote", Parameter: "weight", In: "query", Vulnerable: true,
		Twin: "el-spel-safe", Linked: true,
		Description: "The weight is evaluated as a simulated Spring expression (parseExpression(weight)): integer " +
			"arithmetic is computed, anything else shows SpEL's exception.",
	},
	{
		ID: "el-spel-safe", Title: "Shipping quote parsing a number", Class: "el", CWE: 917,
		Method: "GET", Path: "/safe/quote", Parameter: "weight", In: "query",
		Twin: "el-spel", Linked: true,
		Description: "The weight is parsed as a number; anything else is rejected.",
	},
	{
		ID: "nosqli-catalog", Title: "NoSQL injection (query operators)", Class: "nosqli", CWE: 943,
		Method: "GET", Path: "/nosql/catalog", Parameter: "category", In: "query", Vulnerable: true,
		Twin: "nosqli-catalog-safe", Linked: true,
		Description: "An Express-style catalog (qs parsing) passes category to a simulated MongoDB find: " +
			"category[$ne]=x lists everything, and an unknown operator shows MongoDB's error.",
	},
	{
		ID: "nosqli-catalog-safe", Title: "Catalog casting its input to a string", Class: "nosqli", CWE: 943,
		Method: "GET", Path: "/safe/nosql/catalog", Parameter: "category", In: "query",
		Twin: "nosqli-catalog", Linked: true,
		Description: "The category is cast to a string, so operators arrive as \"[object Object]\".",
	},
	{
		ID: "nosqli-login", Title: "NoSQL injection login bypass", Class: "nosqli", CWE: 943,
		Method: "POST", Path: "/nosql/login", Parameter: "username", In: "body-form", Vulnerable: true,
		Twin: "nosqli-login-safe", Linked: true,
		Description: "A simulated findOne({username, password}) with errors hidden: username[$ne] and password[$ne] " +
			"sign in.",
	},
	{
		ID: "nosqli-login-safe", Title: "Sign-in casting its input to strings", Class: "nosqli", CWE: 943,
		Method: "POST", Path: "/safe/nosql/login", Parameter: "username", In: "body-form",
		Twin: "nosqli-login", Linked: true,
		Description: "Username and password are cast to strings.",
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
		ID: "password-change-no-current", Title: "Password change without the current password", Class: "auth", CWE: 620,
		Method: "GET", Path: "/account/password", Vulnerable: true,
		Twin: "password-change-no-current-safe", Linked: true,
		Description: "The change password form asks for a new password and its confirmation, not the current one. " +
			"Posts are refused: nothing changes.",
	},
	{
		ID: "password-change-no-current-safe", Title: "Password change asking for the current password", Class: "auth", CWE: 620,
		Method: "GET", Path: "/safe/account/password",
		Twin: "password-change-no-current", Linked: true,
		Description: "The form asks for the current password too.",
	},
	{
		ID: "xss-stored-visitors", Title: "Stored XSS (visitor book)", Class: "xss", CWE: 79,
		Method: "POST", Path: "/visitors", Parameter: "note", In: "body-form", Vulnerable: true,
		Twin: "xss-stored-visitors-safe", Linked: true,
		Description: "Notes are shown as posted on the visitor book (after a redirect); names are encoded. Kept in " +
			"memory (300 entries). Script-blocking CSP.",
	},
	{
		ID: "xss-stored-visitors-safe", Title: "Visitor book with encoded notes", Class: "xss", CWE: 79,
		Method: "POST", Path: "/safe/visitors", Parameter: "note", In: "body-form",
		Twin: "xss-stored-visitors", Linked: true,
		Description: "Notes are HTML-encoded.",
	},
	{
		ID: "xss-stored-team-attribute", Title: "Stored XSS (nickname shown on another page, in an attribute)", Class: "xss", CWE: 79,
		Method: "POST", Path: "/nickname", Parameter: "nickname", In: "body-form", Vulnerable: true,
		Twin: "xss-stored-team-attribute-safe", Linked: true,
		Description: "A nickname saved on /nickname is shown on /team in a single-quoted attribute, encoded except for " +
			"single quotes (htmlspecialchars with ENT_COMPAT). Script-blocking CSP.",
	},
	{
		ID: "xss-stored-team-attribute-safe", Title: "Nickname fully encoded on the team page", Class: "xss", CWE: 79,
		Method: "POST", Path: "/safe/nickname", Parameter: "nickname", In: "body-form",
		Twin: "xss-stored-team-attribute", Linked: true,
		Description: "Nicknames are fully HTML-encoded on /safe/team.",
	},
	{
		ID: "xss-stored-ticket-preview", Title: "Stored XSS after a preview step", Class: "xss", CWE: 79,
		Method: "POST", Path: "/tickets/preview", Parameter: "subject", In: "body-form", Vulnerable: true,
		Twin: "xss-stored-ticket-preview-safe",
		Description: "A ticket's subject is previewed (encoded), then created with a second form, and listed on /tickets " +
			"as posted: the multi-step stored XSS that the scanners in \"Why Johnny Can't Pentest\" all missed. " +
			"Script-blocking CSP.",
	},
	{
		ID: "xss-stored-ticket-preview-safe", Title: "Tickets listed encoded", Class: "xss", CWE: 79,
		Method: "POST", Path: "/safe/tickets/preview", Parameter: "subject", In: "body-form",
		Twin:        "xss-stored-ticket-preview",
		Description: "Subjects are HTML-encoded on /safe/tickets.",
	},
	{
		ID: "xss-stored-moderated", Title: "Suggestions held for moderation", Class: "xss", CWE: 79,
		Method: "POST", Path: "/ideas", Parameter: "idea", In: "body-form", Linked: true,
		Description: "Suggestions are kept and never shown (none is approved): nothing to find.",
	},
	{
		ID: "ssi-injection", Title: "Server-side include injection (SSI parsed by the front end)", Class: "ssi", CWE: 97,
		Method: "GET", Path: "/announce", Parameter: "msg", In: "query", Vulnerable: true,
		Twin: "ssi-injection-safe", Linked: true,
		Description: "msg is reflected unencoded into a page the front end parses for SSI, as nginx's ssi on does. " +
			"Simulated: set and echo of a variable work; every other directive (exec, include) is the SSI error " +
			"text. Script-blocking CSP.",
	},
	{
		ID: "ssi-injection-safe", Title: "SSI-parsed page with HTML-encoded input", Class: "ssi", CWE: 97,
		Method: "GET", Path: "/safe/announce", Parameter: "msg", In: "query",
		Twin: "ssi-injection", Linked: true,
		Description: "msg is HTML-encoded, so no directive can come from it.",
	},
	{
		ID: "esi-injection", Title: "Edge side include injection (ESI parsed by the cache)", Class: "esi", CWE: 97,
		Method: "GET", Path: "/offers", Parameter: "code", In: "query", Vulnerable: true,
		Twin: "esi-injection-safe", Linked: true,
		Description: "code is reflected unencoded into a page the cache parses for ESI, as Varnish's do_esi does. " +
			"Simulated: esi:remove works; esi:include and everything else is left as text. Script-blocking CSP.",
	},
	{
		ID: "esi-injection-safe", Title: "ESI-parsed page with HTML-encoded input", Class: "esi", CWE: 97,
		Method: "GET", Path: "/safe/offers", Parameter: "code", In: "query",
		Twin: "esi-injection", Linked: true,
		Description: "code is HTML-encoded, so no ESI tag can come from it.",
	},
	{
		ID: "upload-type-check", Title: "File upload checking only the declared type", Class: "upload", CWE: 434,
		Method: "POST", Path: "/profile/photo", Parameter: "photo", In: "body-multipart", Vulnerable: true,
		Twin: "upload-type-check-safe", Linked: true,
		Description: "Accepts any file sent as image/*, keeps its name, and serves it from /media/profile/, where a .php " +
			"file runs (simulated: only PHP blocks holding nothing but a comment, which vanish; other PHP is refused) " +
			"and inert SVG is served as SVG. No sign-in.",
	},
	{
		ID: "upload-type-check-safe", Title: "Profile photo held for review", Class: "upload", CWE: 434,
		Method: "POST", Path: "/safe/profile/photo", Parameter: "photo", In: "body-multipart",
		Twin: "upload-type-check", Linked: true,
		Description: "Uploads are kept where nothing serves them until reviewed.",
	},
	{
		ID: "upload-active-content", Title: "File upload serving HTML from the site", Class: "upload", CWE: 434,
		Method: "POST", Path: "/support/attach", Parameter: "attachment", In: "body-multipart", Vulnerable: true,
		Twin: "upload-active-content-safe", Linked: true,
		Description: "Refuses server page extensions, but keeps HTML and serves it inline from /attachments/ (only inert " +
			"tags; anything else is a download). No sign-in.",
	},
	{
		ID: "upload-active-content-safe", Title: "Support attachment held for review", Class: "upload", CWE: 434,
		Method: "POST", Path: "/safe/support/attach", Parameter: "attachment", In: "body-multipart",
		Twin: "upload-active-content", Linked: true,
		Description: "Uploads are kept where nothing serves them until reviewed.",
	},
	{
		ID: "code-injection-php-blind-oob", Title: "PHP code injection, blind (out of band)", Class: "code-injection", CWE: 95,
		Method: "GET", Path: "/jobs/greeting", Parameter: "name", In: "query", Vulnerable: true,
		Twin: "code-injection-php-blind-oob-safe", Linked: true,
		Description: "Simulates a background job running eval(\"return 'Hello, \" . $name . \"';\"), which shows nothing: " +
			"'.gethostbyname('host').' (or in an arrow function, '.(fn()=>gethostbyname('host'))().') is reported through Options.Lookup, " +
			"as the lookup PHP would make. Nothing is evaluated.",
	},
	{
		ID: "code-injection-php-blind-oob-safe", Title: "Greeting card job built by concatenation", Class: "code-injection", CWE: 95,
		Method: "GET", Path: "/safe/jobs/greeting", Parameter: "name", In: "query",
		Twin: "code-injection-php-blind-oob", Linked: true,
		Description: "The name is joined to the greeting, never evaluated.",
	},
	{
		ID: "ssti-jinja-blind-oob", Title: "Jinja2 template injection, blind (out of band)", Class: "ssti", CWE: 1336,
		Method: "GET", Path: "/mail/welcome", Parameter: "name", In: "query", Vulnerable: true,
		Twin: "ssti-jinja-blind-oob-safe", Linked: true,
		Description: "Simulates a welcome email whose Jinja2 template is built from the name and rendered where nothing shows: " +
			"Jinja2's way to socket.gethostbyname (through lipsum or self) is reported through Options.Lookup.",
	},
	{
		ID: "ssti-jinja-blind-oob-safe", Title: "Welcome email with the name as a variable", Class: "ssti", CWE: 1336,
		Method: "GET", Path: "/safe/mail/welcome", Parameter: "name", In: "query",
		Twin: "ssti-jinja-blind-oob", Linked: true,
		Description: "The name is a template variable, not template source.",
	},
	{
		ID: "open-proxy", Title: "Open forward proxy (absolute URLs and CONNECT)", Class: "proxy", CWE: 441,
		Method: "GET", Path: "/", Vulnerable: true, Linked: true,
		Description: "Server-wide (with Options.Proxy, or xenon -proxy, the default): requests for other hosts by absolute URL (GET http://example.com/) and CONNECT tunnels " +
			"are answered as a proxy would, from canned pages only (example.com, info.cern.ch, a fake metadata index at " +
			"169.254.169.254); any other host is passed to Options.Lookup and answered 502. Nothing is fetched.",
	},
	{
		ID: "host-routing", Title: "Front end routing by the Host header", Class: "ssrf", CWE: 918,
		Method: "GET", Path: "/", Parameter: "Host", In: "header", Vulnerable: true, Linked: true,
		Description: "Server-wide (with Options.Proxy, or xenon -proxy, the default): a Host of example.com, info.cern.ch, or 169.254.169.254 (at /latest/meta-data/) is " +
			"answered with that host's canned page, as a front end that routes by Host would. Nothing is fetched.",
	},
	{
		ID: "payment-page-unprotected", Title: "Payment page: a tag manager without integrity, no Content-Security-Policy", Class: "payment", CWE: 829,
		Method: "GET", Path: "/shop/checkout", Vulnerable: true, Twin: "payment-page-protected", Linked: true,
		Description: "A checkout with card fields (autocomplete cc-number, cc-csc) that loads Google's tag manager without " +
			"Subresource Integrity and sends no Content-Security-Policy (PCI DSS 6.4.3, 11.6.1). Nothing is charged.",
	},
	{
		ID: "payment-page-protected", Title: "Payment page: a provider's embedded form under a strict policy", Class: "payment", CWE: 829,
		Method: "GET", Path: "/safe/shop/checkout", Twin: "payment-page-unprotected", Linked: true,
		Description: "Stripe's embedded form, and a Content-Security-Policy allowing only the site's and Stripe's scripts.",
	},
	{
		ID: "card-code-in-url", Title: "Card security code in a link", Class: "disclosure", CWE: 598,
		Method: "GET", Path: "/shop/order/confirm", Parameter: "cvv", In: "query", Vulnerable: true, Linked: true,
		Description: "The checkout links an order confirmation URL carrying cvv=123 (made up), which logs keep (PCI DSS 3.3.1).",
	},
	{
		ID: "debug-chromelogger", Title: "Debug log sent in an X-ChromeLogger-Data header", Class: "disclosure", CWE: 215,
		Method: "GET", Path: "/reports/daily", Vulnerable: true, Twin: "debug-chromelogger-safe", Linked: true,
		Description: "The report page's logger sends its log (a query and a file path, made up) base64-encoded in an " +
			"X-ChromeLogger-Data header, for the ChromeLogger browser extension.",
	},
	{
		ID: "debug-chromelogger-safe", Title: "Report page logging on the server", Class: "disclosure", CWE: 215,
		Method: "GET", Path: "/safe/reports/daily", Twin: "debug-chromelogger", Linked: true,
		Description: "No debug headers.",
	},
	{
		ID: "debug-clockwork", Title: "Clockwork recording requests, its store readable", Class: "disclosure", CWE: 489,
		Method: "GET", Path: "/shop/offers", Vulnerable: true, Linked: true,
		Description: "The offers page sends X-Clockwork-Id; /__clockwork/<id> serves the stored record of that request " +
			"(made up: method, URI, controller, a query), as Clockwork does with nothing restricting it.",
	},
	{
		ID: "shellshock-cgi", Title: "Shellshock: a CGI script under unpatched bash (CVE-2014-6271)", Class: "rce", CWE: 78,
		Method: "GET", Path: "/legacy/cgi-bin/status.cgi", Parameter: "User-Agent", In: "header", Vulnerable: true,
		Twin: "shellshock-cgi-safe", Linked: true,
		Description: "Simulates a status script under bash before its 2014 patches: in any header starting \"() { :; };\", " +
			"echo yw$((a*b)) is answered with the product, and a lookup's host is passed to Options.Lookup. Nothing runs.",
	},
	{
		ID: "shellshock-cgi-safe", Title: "CGI script under patched bash", Class: "rce", CWE: 78,
		Method: "GET", Path: "/safe/legacy/cgi-bin/status.cgi", Parameter: "User-Agent", In: "header",
		Twin: "shellshock-cgi", Linked: true,
		Description: "Function definitions in headers are ignored.",
	},
	{
		ID: "text4shell", Title: "Text4Shell: Commons Text 1.9 interpolating a search query (CVE-2022-42889)", Class: "rce", CWE: 94,
		Method: "GET", Path: "/java/search", Parameter: "q", In: "query", Vulnerable: true,
		Twin: "text4shell-safe", Linked: true,
		Description: "Simulates a Java search page formatting its heading with StringSubstitutor.createInterpolator(): a " +
			"${url:UTF-8:http://host/} or ${dns:address|host} lookup's host is passed to Options.Lookup. Nothing is fetched.",
	},
	{
		ID: "text4shell-safe", Title: "Search page on Commons Text 1.10", Class: "rce", CWE: 94,
		Method: "GET", Path: "/safe/java/search", Parameter: "q", In: "query",
		Twin: "text4shell", Linked: true,
		Description: "Lookups are left as text.",
	},
	{
		ID: "httpoxy", Title: "Httpoxy: a CGI page's client takes the Proxy header as HTTP_PROXY", Class: "proxy", CWE: 601,
		Method: "GET", Path: "/legacy/rates", Parameter: "Proxy", In: "header", Vulnerable: true,
		Twin: "httpoxy-safe", Linked: true,
		Description: "Simulates a CGI page fetching exchange rates through the host its Proxy header names: the host is " +
			"passed to Options.Lookup. Nothing is fetched.",
	},
	{
		ID: "httpoxy-safe", Title: "CGI page ignoring the Proxy header", Class: "proxy", CWE: 601,
		Method: "GET", Path: "/safe/legacy/rates", Parameter: "Proxy", In: "header",
		Twin: "httpoxy", Linked: true,
		Description: "The Proxy header is ignored, as patched CGI does.",
	},
	{
		ID: "ssrf-header-referer", Title: "Server-side request forgery through the Referer (link checker)", Class: "ssrf", CWE: 918,
		Method: "GET", Path: "/blog/", Parameter: "Referer", In: "header", Vulnerable: true,
		Twin: "ssrf-header-referer-safe", Linked: true,
		Description: "Simulates a blog whose link checker fetches the page a visitor came from: the Referer's host is " +
			"passed to Options.Lookup. Nothing is fetched.",
	},
	{
		ID: "ssrf-header-referer-safe", Title: "Blog that checks no links", Class: "ssrf", CWE: 918,
		Method: "GET", Path: "/safe/blog/", Parameter: "Referer", In: "header",
		Twin: "ssrf-header-referer", Linked: true,
		Description: "The Referer is ignored.",
	},
	{
		ID: "ssrf-inband-preview", Title: "Server-side request forgery, in band (link preview)", Class: "ssrf", CWE: 918,
		Method: "GET", Path: "/tools/fetch", Parameter: "url", In: "query", Vulnerable: true,
		Twin: "ssrf-inband-preview-safe", Linked: true,
		Description: "Simulates a link preview that fetches any URL and shows what came back. It answers only from itself: " +
			"its own pages (its host, or the loopback address on any port), a fake cloud metadata index at " +
			"http://169.254.169.254/latest/meta-data/, and the fake /etc/passwd by file:. Nothing leaves the process.",
	},
	{
		ID: "ssrf-inband-preview-safe", Title: "Link preview of its partner's site only", Class: "ssrf", CWE: 918,
		Method: "GET", Path: "/safe/tools/fetch", Parameter: "url", In: "query",
		Twin: "ssrf-inband-preview", Linked: true,
		Description: "Only https://partner.example/ can be previewed; nothing is fetched.",
	},
	{
		ID: "rfi-pages", Title: "Remote file inclusion (include of a URL)", Class: "rfi", CWE: 98,
		Method: "GET", Path: "/pages/view", Parameter: "page", In: "query", Vulnerable: true,
		Twin: "rfi-pages-safe", Linked: true,
		Description: "Simulates include($_GET['page']) with allow_url_include on: a data: URL (plain or base64) holding " +
			"<?php echo strrev('...'); ?> shows the string reversed, as PHP would run it. Nothing is evaluated.",
	},
	{
		ID: "rfi-pages-safe", Title: "Pages chosen from a fixed list", Class: "rfi", CWE: 98,
		Method: "GET", Path: "/safe/pages/view", Parameter: "page", In: "query",
		Twin: "rfi-pages", Linked: true,
		Description: "The name selects one of the site's pages; nothing is included.",
	},
	{
		ID: "code-injection-php-calc", Title: "PHP code injection (calculator eval)", Class: "code-injection", CWE: 95,
		Method: "GET", Path: "/tools/calc", Parameter: "expr", In: "query", Vulnerable: true,
		Twin: "code-injection-php-calc-safe", Linked: true,
		Description: "Simulates eval('return ' . $expr . ';'): arithmetic, and strrev('...') is evaluated (shown " +
			"reversed); anything else is PHP's parse error for eval()'d code. Nothing is evaluated.",
	},
	{
		ID: "code-injection-php-calc-safe", Title: "Calculator with its own arithmetic parser", Class: "code-injection", CWE: 95,
		Method: "GET", Path: "/safe/tools/calc", Parameter: "expr", In: "query",
		Twin: "code-injection-php-calc", Linked: true,
		Description: "Only two numbers and an operator are computed.",
	},
	{
		ID: "code-injection-python-greeting", Title: "Python code injection (string literal in eval)", Class: "code-injection", CWE: 95,
		Method: "GET", Path: "/greeting", Parameter: "name", In: "query", Vulnerable: true,
		Twin: "code-injection-python-greeting-safe", Linked: true,
		Description: "Simulates eval(\"'Hello, \" + name + \"'\"): '+'...'[::-1]+' is shown reversed, Python-only " +
			"expressions evaluating to '' leave the page as it was, anything else that breaks the literal is a 500.",
	},
	{
		ID: "code-injection-python-greeting-safe", Title: "Greeting without eval", Class: "code-injection", CWE: 95,
		Method: "GET", Path: "/safe/greeting", Parameter: "name", In: "query",
		Twin: "code-injection-python-greeting", Linked: true,
		Description: "The name is HTML-encoded into the page.",
	},
	{
		ID: "code-injection-ruby-errors", Title: "Ruby code injection (eval errors shown)", Class: "code-injection", CWE: 95,
		Method: "GET", Path: "/notes/save", Parameter: "title", In: "query", Vulnerable: true,
		Twin: "code-injection-ruby-errors-safe", Linked: true,
		Description: "Simulates eval(\"title = '\" + title + \"'\"): the result isn't shown, but an unterminated string " +
			"shows Ruby's SyntaxError for (eval at /app/notes.rb:12).",
	},
	{
		ID: "code-injection-ruby-errors-safe", Title: "Note saved without eval", Class: "code-injection", CWE: 95,
		Method: "GET", Path: "/safe/notes/save", Parameter: "title", In: "query",
		Twin: "code-injection-ruby-errors", Linked: true,
		Description: "Every title is saved.",
	},
	{
		ID: "code-injection-node-blind", Title: "Node.js code injection (nothing shown)", Class: "code-injection", CWE: 95,
		Method: "GET", Path: "/events/log", Parameter: "name", In: "query", Vulnerable: true,
		Twin: "code-injection-node-blind-safe", Linked: true,
		Description: "Simulates vm.runInNewContext(\"event = '\" + name + \"'\"): JavaScript-only expressions evaluating " +
			"to '' leave the page as it was, anything else that breaks the literal is a 500. Nothing is shown.",
	},
	{
		ID: "code-injection-node-blind-safe", Title: "Event logged without eval", Class: "code-injection", CWE: 95,
		Method: "GET", Path: "/safe/events/log", Parameter: "name", In: "query",
		Twin: "code-injection-node-blind", Linked: true,
		Description: "Every event is logged.",
	},
	{
		ID: "css-injection-style-attr", Title: "CSS injection (style attribute)", Class: "css-injection", CWE: 74,
		Method: "GET", Path: "/theme", Parameter: "accent", In: "query", Vulnerable: true,
		Twin: "css-injection-style-attr-safe", Linked: true,
		Description: "The accent color is HTML-encoded into a style attribute: no cross-site scripting, but a " +
			"semicolon adds declarations of the attacker's (an overlay, a background image that calls out).",
	},
	{
		ID: "css-injection-style-attr-safe", Title: "Style attribute from an allowlist", Class: "css-injection", CWE: 74,
		Method: "GET", Path: "/safe/theme", Parameter: "accent", In: "query",
		Twin: "css-injection-style-attr", Linked: true,
		Description: "Only a hex color or a color name is used.",
	},
	{
		ID: "css-injection-style-block", Title: "CSS injection (style element)", Class: "css-injection", CWE: 74,
		Method: "GET", Path: "/banner", Parameter: "bg", In: "query", Vulnerable: true,
		Twin: "css-injection-style-block-safe", Linked: true,
		Description: "The background is HTML-encoded into a <style> element, so </style> can't close it, but " +
			"braces add rules of the attacker's (attribute selectors that read the page).",
	},
	{
		ID: "css-injection-style-block-safe", Title: "Style element value from an allowlist", Class: "css-injection", CWE: 74,
		Method: "GET", Path: "/safe/banner", Parameter: "bg", In: "query",
		Twin: "css-injection-style-block", Linked: true,
		Description: "Only a hex color or a color name is used.",
	},
	{
		ID: "css-injection-import", Title: "Style sheet imported from a URL in the request", Class: "css-injection", CWE: 74,
		Method: "GET", Path: "/print", Parameter: "stylesheet", In: "query", Vulnerable: true,
		Twin: "css-injection-import-safe", Linked: true,
		Description: "The page's <link rel=stylesheet> takes its URL from the query: any host's style sheet.",
	},
	{
		ID: "css-injection-import-safe", Title: "Style sheet chosen by name", Class: "css-injection", CWE: 74,
		Method: "GET", Path: "/safe/print", Parameter: "style", In: "query",
		Twin: "css-injection-import", Linked: true,
		Description: "A style name picks one of the site's own style sheets.",
	},
	{
		ID: "link-manipulation", Title: "Link manipulation", Class: "link-manipulation", CWE: 601,
		Method: "GET", Path: "/story", Parameter: "back", In: "query", Vulnerable: true,
		Twin: "link-manipulation-safe", Linked: true,
		Description: "The back link's URL comes from the query; javascript: is refused, but any http(s) host, " +
			"or //host, is linked.",
	},
	{
		ID: "link-manipulation-safe", Title: "Back link to the site's own paths", Class: "link-manipulation", CWE: 601,
		Method: "GET", Path: "/safe/story", Parameter: "back", In: "query",
		Twin: "link-manipulation", Linked: true,
		Description: "Only paths on the site (not //host) are linked.",
	},
	{
		ID: "form-action-hijacking", Title: "Form action hijacking (sign-in form)", Class: "form-action", CWE: 601,
		Method: "GET", Path: "/account/sign-in", Parameter: "continue", In: "query", Vulnerable: true,
		Twin: "form-action-hijacking-safe", Linked: true,
		Description: "The sign-in form, with a password field, posts to the URL in continue (http(s) or a path): " +
			"another host's, if the link says so. The CSP's form-action 'self' keeps browsers from sending it.",
	},
	{
		ID: "form-action-hijacking-safe", Title: "Sign-in form posting to itself", Class: "form-action", CWE: 601,
		Method: "GET", Path: "/safe/account/sign-in", Parameter: "continue", In: "query",
		Twin: "form-action-hijacking", Linked: true,
		Description: "The form posts to itself and carries continue in a hidden field.",
	},
	{
		ID: "base-href-injection", Title: "Base URL from the request (relative script)", Class: "xss", CWE: 79,
		Method: "GET", Path: "/handbook/", Parameter: "base", In: "query", Vulnerable: true,
		Twin: "base-href-injection-safe", Linked: true,
		Description: "<base href> comes from the query (http(s) or a path), and the page loads js/handbook.js by a " +
			"relative URL: another host's base loads that host's script. CSP blocks it in browsers.",
	},
	{
		ID: "base-href-injection-safe", Title: "Fixed base URL", Class: "xss", CWE: 79,
		Method: "GET", Path: "/safe/handbook/", Parameter: "base", In: "query",
		Twin: "base-href-injection", Linked: true,
		Description: "The base URL is fixed.",
	},
	{
		ID: "xss-handler-encoded", Title: "Reflected XSS (HTML-encoded in an event handler)", Class: "xss", CWE: 79,
		Method: "GET", Path: "/vote", Parameter: "review", In: "query", Vulnerable: true,
		Twin: "xss-handler-encoded-safe", Linked: true,
		Description: "The review is HTML-encoded into a string in an onclick handler. The browser decodes &#39; before " +
			"it runs the handler, so an encoded quote still ends the string. Script-blocking CSP.",
	},
	{
		ID: "xss-handler-encoded-safe", Title: "Event handler string escaped for JavaScript, then HTML", Class: "xss", CWE: 79,
		Method: "GET", Path: "/safe/vote", Parameter: "review", In: "query",
		Twin: "xss-handler-encoded", Linked: true,
		Description: "The review is escaped with \\u0027-style escapes for the string, then HTML-encoded.",
	},
	{
		ID: "xss-script-backslash", Title: "Reflected XSS (script string, backslash not escaped)", Class: "xss", CWE: 79,
		Method: "GET", Path: "/suggest", Parameter: "term", In: "query", Vulnerable: true,
		Twin: "xss-script-backslash-safe", Linked: true,
		Description: "The term is put in a script string with quotes and angle brackets escaped, but not backslashes: " +
			"\\' becomes \\\\', and the quote ends the string. Script-blocking CSP.",
	},
	{
		ID: "xss-script-backslash-safe", Title: "Script string fully escaped", Class: "xss", CWE: 79,
		Method: "GET", Path: "/safe/suggest", Parameter: "term", In: "query",
		Twin: "xss-script-backslash", Linked: true,
		Description: "Backslashes are escaped too, with every other special character.",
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
	// Passive-check scenarios.
	{
		ID: "security-headers-missing", Title: "Security headers missing", Class: "headers", CWE: 693,
		Method: "GET", Path: "/", Vulnerable: true, Linked: true,
		Description: "Pages send no X-Frame-Options, X-Content-Type-Options, Content-Security-Policy " +
			"(except the XSS pages), Referrer-Policy, Permissions-Policy, or Strict-Transport-Security.",
	},
	{
		ID: "header-disclosure-proxy", Title: "Infrastructure disclosure headers", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/blog", Vulnerable: true, Linked: true,
		Description: "X-Pingback (WordPress), Via (Varnish/6.0), and X-Backend-Server (an internal host name).",
	},
	{
		ID: "header-disclosure-aspnet", Title: "ASP.NET version headers", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/legacy/default.aspx", Vulnerable: true, Linked: true,
		Description: "X-AspNet-Version: 4.0.30319, X-AspNetMvc-Version: 5.2, X-Powered-By: ASP.NET.",
	},
	{
		ID: "header-disclosure-runtime", Title: "X-Runtime header", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/api/status", Vulnerable: true, Linked: true,
		Description: "A Rails-style X-Runtime header, which exposes request timing.",
	},
	{
		ID: "header-legacy-misconfig", Title: "Legacy header misconfigurations", Class: "headers", CWE: 693,
		Method: "GET", Path: "/legacy/default.aspx", Vulnerable: true, Linked: true,
		Description: "Conflicting duplicate X-Frame-Options headers (SAMEORIGIN and the obsolete ALLOW-FROM), " +
			"the deprecated X-XSS-Protection header, and text/html without a charset.",
	},
	{
		ID: "header-content-type-missing", Title: "Response without Content-Type", Class: "headers", CWE: 16,
		Method: "GET", Path: "/legacy/export", Vulnerable: true, Linked: true,
		Description: "A CSV export sent with no Content-Type header, leaving browsers to sniff.",
	},
	{
		ID: "cookie-legacy", Title: "Load balancer and SameSite=None cookies", Class: "cookie", CWE: 200,
		Method: "GET", Path: "/legacy/default.aspx", Vulnerable: true, Linked: true,
		Description: "A BIG-IP persistence cookie encoding 10.1.1.100:80, a NetScaler one (NSC_) encoding " +
			"10.15.204.104:80, and a SameSite=None session cookie without Secure, which browsers reject.",
	},
	{
		ID: "cache-session-public", Title: "Session cookie on a publicly cacheable response", Class: "cache", CWE: 524,
		Method: "GET", Path: "/account", Vulnerable: true, Twin: "cache-session-public-safe", Linked: true,
		Description: "Sets a session cookie with Cache-Control: public, max-age=3600, so shared caches may " +
			"store and replay it.",
	},
	{
		ID: "cache-session-public-safe", Title: "Session cookie on an uncacheable response", Class: "cache", CWE: 524,
		Method: "GET", Path: "/safe/account", Twin: "cache-session-public", Linked: true,
		Description: "Cache-Control: no-store; cookie with Secure, HttpOnly, and SameSite.",
	},
	{
		ID: "cors-reflected", Title: "CORS reflects any origin with credentials", Class: "cors", CWE: 942,
		Method: "GET", Path: "/api/profile", Vulnerable: true, Twin: "cors-reflected-safe", Linked: true,
		Description: "Access-Control-Allow-Origin echoes the request Origin, with Allow-Credentials: true.",
	},
	{
		ID: "cors-reflected-safe", Title: "CORS with an origin allow-list", Class: "cors", CWE: 942,
		Method: "GET", Path: "/safe/api/profile", Twin: "cors-reflected", Linked: true,
		Description: "Only https://app.example.com is allowed.",
	},
	{
		ID: "cors-wildcard", Title: "CORS allows any origin", Class: "cors", CWE: 942,
		Method: "GET", Path: "/api/public", Vulnerable: true, Linked: true,
		Description: "Access-Control-Allow-Origin: * on a public, unauthenticated API (low risk).",
	},
	{
		ID: "cors-prefix-match", Title: "CORS allow-list checked by prefix", Class: "cors", CWE: 942,
		Method: "GET", Path: "/api/settings", Vulnerable: true, Twin: "cors-prefix-match-safe", Linked: true,
		Description: "Origins starting with https://<host> are allowed with credentials, so https://<host>.attacker.example is too.",
	},
	{
		ID: "cors-prefix-match-safe", Title: "CORS allow-list compared exactly", Class: "cors", CWE: 942,
		Method: "GET", Path: "/safe/api/settings", Twin: "cors-prefix-match", Linked: true,
		Description: "Only https://<host> is allowed.",
	},
	{
		ID: "cors-http-origin", Title: "CORS trusts the site over http://", Class: "cors", CWE: 942,
		Method: "GET", Path: "/api/billing", Vulnerable: true, Twin: "cors-http-origin-safe", Linked: true,
		Description: "The origin's host is compared, not its scheme, so http://<host> is allowed with credentials (reported over HTTPS).",
	},
	{
		ID: "cors-http-origin-safe", Title: "CORS trusts the site over https:// only", Class: "cors", CWE: 942,
		Method: "GET", Path: "/safe/api/billing", Twin: "cors-http-origin", Linked: true,
		Description: "Only https://<host> is allowed.",
	},
	{
		ID: "session-in-url", Title: "Session ID in the URL", Class: "session", CWE: 598,
		Method: "GET", Path: "/store/", Vulnerable: true, Twin: "session-in-url-safe", Linked: true,
		Description: "Links carry ;jsessionid=, the value of the JSESSIONID cookie the page sets, as servlet containers rewrite URLs.",
	},
	{
		ID: "session-in-url-safe", Title: "Session ID in a cookie only", Class: "session", CWE: 598,
		Method: "GET", Path: "/safe/store/", Twin: "session-in-url", Linked: true,
		Description: "The same cookie; the links don't carry it.",
	},
	{
		ID: "redos-username", Title: "Regular expression denial of service", Class: "redos", CWE: 1333,
		Method: "GET", Path: "/username-check", Parameter: "username", In: "query", Vulnerable: true,
		Twin: "redos-username-safe", Linked: true,
		Description: "^([a-zA-Z0-9]+[._-]?)*$ backtracks over a run of letters ended by a character it can't match: " +
			"each letter past 18 doubles the time (simulated with a capped sleep).",
	},
	{
		ID: "redos-username-safe", Title: "Username check with a linear pattern", Class: "redos", CWE: 1333,
		Method: "GET", Path: "/safe/username-check", Parameter: "username", In: "query",
		Twin: "redos-username", Linked: true,
		Description: "^[a-zA-Z0-9]+(?:[._-][a-zA-Z0-9]+)*$: each character matches one way.",
	},
	{
		ID: "redos-if-none-match", Title: "Quadratic If-None-Match parsing", Class: "redos", CWE: 1333,
		Method: "GET", Path: "/press-releases", Parameter: "If-None-Match", In: "header", Vulnerable: true,
		Twin: "redos-if-none-match-safe", Linked: true,
		Description: "The page has an ETag, and If-None-Match is split on /\\s*,\\s*/, quadratic over a run of spaces " +
			"(as Rails before 7.0.4.1 on Ruby before 3.2; simulated with a capped sleep).",
	},
	{
		ID: "redos-if-none-match-safe", Title: "If-None-Match split on commas", Class: "redos", CWE: 1333,
		Method: "GET", Path: "/safe/press-releases", Parameter: "If-None-Match", In: "header",
		Twin: "redos-if-none-match", Linked: true,
		Description: "The same page, splitting on commas and trimming each tag.",
	},
	{
		ID: "password-get-form", Title: "Sign-in form submitted with GET", Class: "auth", CWE: 598,
		Method: "GET", Path: "/quick-login", Parameter: "password", In: "query", Vulnerable: true, Twin: "password-get-form-safe", Linked: true,
		Description: "method=\"get\" puts the password in the URL. No password is accepted.",
	},
	{
		ID: "password-get-form-safe", Title: "Sign-in form submitted with POST", Class: "auth", CWE: 598,
		Method: "POST", Path: "/safe/quick-login", Parameter: "password", In: "body-form", Twin: "password-get-form", Linked: true,
		Description: "The same form, posted.",
	},
	{
		ID: "api-key-in-url", Title: "API key in a URL", Class: "info-disclosure", CWE: 598,
		Method: "GET", Path: "/maps", Parameter: "api_key", In: "query", Vulnerable: true, Twin: "api-key-in-url-safe", Linked: true,
		Description: "The map link carries api_key=. The key opens nothing.",
	},
	{
		ID: "api-key-in-url-safe", Title: "Map links without a key", Class: "info-disclosure", CWE: 598,
		Method: "GET", Path: "/safe/maps", Twin: "api-key-in-url", Linked: true,
		Description: "The tiles need no key.",
	},
	{
		ID: "internal-ip", Title: "Internal IP address disclosed", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/about", Vulnerable: true, Linked: true,
		Description: "An HTML comment mentions 10.0.4.12.",
	},
	{
		ID: "mixed-content", Title: "Mixed content and missing SRI", Class: "content", CWE: 319,
		Method: "GET", Path: "/gallery", Vulnerable: true, Twin: "mixed-content-safe", Linked: true,
		Description: "Loads an image and a script over http:// (mixed content when the page is served over " +
			"HTTPS) and a cross-origin script without Subresource Integrity.",
	},
	{
		ID: "mixed-content-safe", Title: "Relative resources and SRI", Class: "content", CWE: 319,
		Method: "GET", Path: "/safe/gallery", Twin: "mixed-content", Linked: true,
		Description: "Relative URLs, and the cross-origin script carries an integrity hash.",
	},
	{
		ID: "trace-enabled", Title: "HTTP TRACE enabled", Class: "methods", CWE: 693,
		Method: "TRACE", Path: "/", Vulnerable: true, Linked: true,
		Description: "TRACE echoes the request, including headers, on every path.",
	},
	{
		ID: "tls-upgrade", Title: "HTTP upgrade to TLS (RFC 2817) accepted", Class: "tls", CWE: 319,
		Method: "GET", Path: "/", Vulnerable: true, Linked: true,
		Description: "A request with Upgrade: TLS/1.0 and Connection: Upgrade gets 101 Switching Protocols " +
			"on any path, as Apache with SSLEngine optional answers (the Opossum attack's precondition). " +
			"The connection is then closed.",
	},
	{
		ID: "webdav-enabled", Title: "WebDAV PROPFIND enabled", Class: "methods", CWE: 200,
		Method: "PROPFIND", Path: "/", Vulnerable: true, Linked: true,
		Description: "PROPFIND returns a 207 Multi-Status listing.",
	},
	{
		ID: "options-methods", Title: "Risky methods advertised", Class: "methods", CWE: 200,
		Method: "OPTIONS", Path: "/", Vulnerable: true, Linked: true,
		Description: "OPTIONS advertises PUT, DELETE, TRACE, and PROPFIND in Allow and Public.",
	},
	{
		ID: "error-page-version", Title: "Server version on error pages", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/no-such-page", Vulnerable: true,
		Description: "Unknown paths return nginx's default 404 page, showing nginx/1.14.0 (Ubuntu).",
	},
	{
		ID: "software-wordpress", Title: "Outdated WordPress", Class: "software", CWE: 1104,
		Method: "GET", Path: "/blog", Vulnerable: true, Linked: true,
		Description: "WordPress 4.9.8, disclosed by the generator meta tag on /blog and by /readme.html.",
	},
	{
		ID: "software-unsupported-banner", Title: "End-of-life Apache and PHP", Class: "software", CWE: 1104,
		Method: "GET", Path: "/wiki", Vulnerable: true, Linked: true,
		Description: "Server: Apache/2.2.34 (Unix) PHP/5.6.40 (both lines are end of life; no distribution " +
			"marker, so no backport caveat).",
	},
	{
		ID: "software-tomcat-error-page", Title: "End-of-life Tomcat on error pages", Class: "software", CWE: 1104,
		Method: "GET", Path: "/reports/q3", Vulnerable: true, Linked: true,
		Description: "Pages under /reports/ return Apache Tomcat 8.5.32's default 404 page.",
	},
	{
		ID: "phpinfo-linked", Title: "phpinfo() page under an unusual name, linked", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/tools/server-diag.php", Vulnerable: true, Linked: true,
		Description: "The Internal Tools page links a \"Server diagnostics\" script that prints phpinfo(): no " +
			"wordlist would guess the name, so only checking crawled pages' content finds it.",
	},
	{
		ID: "software-phpinfo-php", Title: "End-of-life PHP on phpinfo", Class: "software", CWE: 1104,
		Method: "GET", Path: "/phpinfo.php", Vulnerable: true,
		Description: "X-Powered-By: PHP/5.0.4 on the (unlinked) phpinfo page.",
	},
	{
		ID: "software-nginx-error-page", Title: "End-of-life nginx on error pages", Class: "software", CWE: 1104,
		Method: "GET", Path: "/no-such-page", Vulnerable: true,
		Description: "The default 404 page shows nginx/1.14.0 (Ubuntu): an end-of-life line, reported with the " +
			"distribution backport caveat.",
	},
	{
		ID: "error-aspnet-ysod", Title: "ASP.NET error page with stack trace", Class: "errors", CWE: 209,
		Method: "GET", Path: "/legacy/report.aspx", Vulnerable: true, Linked: true,
		Description: "A 500 \"Server Error in '/' Application\" page with a NullReferenceException stack trace " +
			"and source path.",
	},
	{
		ID: "error-python-traceback", Title: "Python traceback", Class: "errors", CWE: 209,
		Method: "GET", Path: "/api/orders", Vulnerable: true, Twin: "error-python-traceback-safe", Linked: true,
		Description: "A 500 response containing a Python traceback.",
	},
	{
		ID: "error-python-traceback-safe", Title: "Generic API error", Class: "errors", CWE: 209,
		Method: "GET", Path: "/safe/api/orders", Twin: "error-python-traceback", Linked: true,
		Description: "A 500 response with a generic JSON error and a reference ID.",
	},
	{
		ID: "error-java-probe", Title: "Java stack trace on invalid input", Class: "errors", CWE: 209,
		Method: "GET", Path: "/calendar", Parameter: "month", In: "query", Vulnerable: true,
		Twin: "error-java-probe-safe", Linked: true,
		Description: "A non-numeric month produces a 500 page with a NumberFormatException stack trace. Normal " +
			"pages never show it; only scanner input does.",
	},
	{
		ID: "error-java-probe-safe", Title: "Calendar with input validation", Class: "errors", CWE: 209,
		Method: "GET", Path: "/safe/calendar", Parameter: "month", In: "query",
		Twin: "error-java-probe", Linked: true,
		Description: "Invalid months get a 400 with a friendly message.",
	},
	{
		ID: "internal-ip-no-host", Title: "Internal IP disclosed to requests without Host", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/static", Vulnerable: true,
		Description: "HTTP/1.0 requests without a Host header get absolute URLs built from 10.20.30.40: a 301 for " +
			"directories requested without the trailing slash (/static, /legacy, /api, /reports, /safe), and " +
			"Content-Location on /.",
	},
	{
		ID: "js-vulnerable-content", Title: "Vulnerable jQuery identified by content", Class: "software", CWE: 1104,
		Method: "GET", Path: "/static/js/vendor.js", Vulnerable: true, Linked: true,
		Description: "/blog loads /static/js/vendor.js, which carries a jQuery 1.8.3 banner (a stub, not jQuery).",
	},
	{
		ID: "js-vulnerable-cdn", Title: "Vulnerable jQuery from a CDN URL", Class: "software", CWE: 1104,
		Method: "GET", Path: "/gallery", Vulnerable: true, Twin: "js-current-cdn", Linked: true,
		Description: "/gallery references jQuery 1.12.4 on a third-party CDN; identifiable by URL only.",
	},
	{
		ID: "js-current-cdn", Title: "Current jQuery from a CDN URL", Class: "software", CWE: 1104,
		Method: "GET", Path: "/safe/gallery", Twin: "js-vulnerable-cdn", Linked: true,
		Description: "/safe/gallery references jQuery 3.7.1 with SRI.",
	},
	{
		ID: "hg-exposed", Title: "Mercurial metadata exposed", Class: "info-disclosure", CWE: 538,
		Method: "GET", Path: "/.hg/requires", Vulnerable: true,
		Description: "/.hg/requires is served (not linked).",
	},
	{
		ID: "nginx-status", Title: "nginx stub_status exposed", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/nginx_status", Vulnerable: true,
		Description: "nginx stub_status output (not linked).",
	},
	{
		ID: "crossdomain-permissive", Title: "Permissive crossdomain.xml", Class: "cors", CWE: 942,
		Method: "GET", Path: "/crossdomain.xml", Vulnerable: true,
		Description: `A Flash/Silverlight cross-domain policy with allow-access-from domain="*" (not linked).`,
	},
	{
		ID: "ws-ftp-log", Title: "WS_FTP log exposed", Class: "info-disclosure", CWE: 538,
		Method: "GET", Path: "/WS_FTP.LOG", Vulnerable: true,
		Description: "A WS_FTP transfer log revealing local paths and file names (not linked).",
	},
	{
		ID: "version-file", Title: "Version-revealing readme", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/readme.html", Vulnerable: true,
		Description: "WordPress readme.html showing Version 4.9.8 (not linked).",
	},
	{
		ID: "elmah-exposed", Title: "ELMAH error log exposed", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/elmah.axd", Vulnerable: true,
		Description: "An ELMAH error log page (not linked).",
	},
	{
		ID: "trace-axd-exposed", Title: "ASP.NET trace viewer exposed", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/trace.axd", Vulnerable: true,
		Description: "The ASP.NET Trace.axd viewer (not linked).",
	},
	{
		ID: "sitemap", Title: "Sitemap index declared in robots.txt", Class: "discovery",
		Method: "GET", Path: "/sitemap_index.xml", Vulnerable: true,
		Description: "robots.txt declares a sitemap index (and a sitemap on another host, which must not be " +
			"fetched). The index lists a plain sitemap and a gzip-compressed one; the latter is the only " +
			"route to the archive pages. Informational: a scanner should report the sitemap and crawl it.",
	},
	{
		ID: "xss-sitemap-archive", Title: "Reflected XSS on a page listed only in the sitemap", Class: "xss", CWE: 79,
		Method: "GET", Path: "/archive/entry", Parameter: "title", In: "query", Vulnerable: true,
		Twin:        "xss-sitemap-archive-safe",
		Description: "The title is reflected without encoding. Nothing links to the page; it appears only in the gzip sitemap.",
	},
	{
		ID: "xss-sitemap-archive-safe", Title: "Sitemap-only archive page with HTML encoding", Class: "xss", CWE: 79,
		Method: "GET", Path: "/safe/archive/entry", Parameter: "title", In: "query",
		Twin:        "xss-sitemap-archive",
		Description: "The title is HTML-encoded. Listed only in the gzip sitemap.",
	},
	{
		ID: "sqli-robots-staging", Title: "SQL injection in a staging area named only in robots.txt", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/staging/orders", Parameter: "ref", In: "query", Vulnerable: true,
		Twin: "sqli-robots-staging-safe",
		Description: "robots.txt disallows /staging/, which nothing links to. That page links to an order lookup " +
			"whose ref is concatenated into a string WHERE clause: an unbalanced quote produces a MySQL error.",
	},
	{
		ID: "sqli-robots-staging-safe", Title: "Staging order lookup with parameterized query", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/safe/staging/orders", Parameter: "ref", In: "query",
		Twin:        "sqli-robots-staging",
		Description: "Named only in robots.txt (/safe/staging/); quotes are handled correctly.",
	},
	{
		ID: "backup-source", Title: "Backup of an ASP.NET page served as source", Class: "backup", CWE: 530,
		Method: "GET", Path: "/legacy/default.aspx.bak", Vulnerable: true, Twin: "backup-executed-safe",
		Description: "A .bak copy of /legacy/default.aspx is served as a file, revealing its source and a " +
			"(fake) connection string.",
	},
	{
		ID: "backup-executed-safe", Title: "Backup names executed as the page", Class: "backup", CWE: 530,
		Method: "GET", Path: "/safe/report.php.bak", Twin: "backup-source",
		Description: "Any path starting with /safe/report.php returns the rendered report, as Apache does when " +
			"it executes report.php.bak as PHP: nothing is disclosed.",
	},
	{
		ID: "backup-soft404-safe", Title: "Soft 404 under /safe/docs/", Class: "backup", CWE: 530,
		Method: "GET", Path: "/safe/docs/guide.php.bak",
		Description: "Every path under /safe/docs/ returns 200 with a not-found page that echoes the path.",
	},
	{
		ID: "backup-copy", Title: "Older copy of a page", Class: "backup", CWE: 530,
		Method: "GET", Path: "/about.old", Vulnerable: true,
		Description: "/about.old is an older version of /about with different content.",
	},
	{
		ID: "backup-archive", Title: "Zip archive of a directory", Class: "backup", CWE: 530,
		Method: "GET", Path: "/legacy.zip", Vulnerable: true,
		Description: "A zip of /legacy/ including its source and web.config (fake credentials).",
	},
	{
		ID: "backup-sql-dump", Title: "Database dump in the web root", Class: "backup", CWE: 530,
		Method: "GET", Path: "/backup.sql", Vulnerable: true,
		Description: "A mysqldump of a users table (fake data).",
	},
	{
		ID: "software-apache-modules", Title: "Apache banner listing end-of-life modules", Class: "software", CWE: 1104,
		Method: "GET", Path: "/tools", Vulnerable: true, Linked: true,
		Description: "Server: Apache/2.4.41 (Unix) OpenSSL/1.1.1d mod_perl/2.0.11 Perl/v5.30.0 mod_wsgi/4.6.8 " +
			"Python/3.8. Apache is outdated; OpenSSL 1.1.1, Perl 5.30, and Python 3.8 are end-of-life.",
	},
	{
		ID: "tomcat-manager", Title: "Tomcat Manager exposed", Class: "apps", CWE: 749,
		Method: "GET", Path: "/manager/html", Vulnerable: true, Twin: "tomcat-host-manager-safe",
		Description: "The Tomcat Manager asks for credentials (401) from any address.",
	},
	{
		ID: "tomcat-host-manager-safe", Title: "Tomcat Host Manager restricted", Class: "apps", CWE: 749,
		Method: "GET", Path: "/host-manager/html", Twin: "tomcat-manager",
		Description: "The Host Manager refuses remote access (403); its page also mentions tomcat-users.xml.",
	},
	{
		ID: "tomcat-manager-password", Title: "Tomcat Manager example password", Class: "apps", CWE: 1392,
		Method: "GET", Path: "/manager/html", Vulnerable: true,
		Description: "The Manager accepts tomcat / s3cret, the example in Tomcat's documentation. Like Tomcat's " +
			"LockOutRealm, five failed logins lock a user.",
	},
	{
		ID: "tomcat-version-probes", Title: "Tomcat version on other error pages", Class: "software", CWE: 1104,
		Method: "YAWAST", Path: "/", Vulnerable: true, Linked: true,
		Description: "Normal 404s are custom, but unknown verbs (501) and an unsatisfiable Accept header (406) " +
			"reach Tomcat 9.0.31's default error pages.",
	},
	{
		ID: "tomcat-put-rce", Title: "Tomcat JSP upload via PUT (CVE-2017-12617)", Class: "rce", CWE: 434,
		Method: "PUT", Path: "/reports/", Vulnerable: true, Twin: "tomcat-put-rce-safe",
		Description: "The /reports/ Tomcat application stores PUT bodies whose name ends in \".jsp/\" and serves " +
			"them as JSP; only a scanner's print-a-reversed-string probe is \"run\".",
	},
	{
		ID: "tomcat-put-rce-safe", Title: "Read-only Tomcat DefaultServlet", Class: "rce", CWE: 434,
		Method: "PUT", Path: "/safe/reports/", Twin: "tomcat-put-rce",
		Description: "The /safe/reports/ Tomcat application refuses PUT (403).",
	},
	{
		ID: "nginx-alias-traversal", Title: "nginx alias traversal (off-by-slash)", Class: "traversal", CWE: 22,
		Method: "GET", Path: "/brochures/brochure.txt", Vulnerable: true, Twin: "nginx-alias-traversal-safe", Linked: true,
		Description: "location /brochures { alias /srv/site/files/; }: /brochures../ reaches the site's directory, " +
			"with a (fake) .env.",
	},
	{
		ID: "reverse-proxy-front", Title: "A reverse proxy in front of the site", Class: "recon",
		Method: "TRACE", Path: "/", Linked: true,
		Description: "Over plain HTTP, with DesyncListener: the front end (HAProxy) answers requests whose headers are over " +
			"32KB with its own 400 page, and adds X-Forwarded-For to what it forwards, which TRACE's echo shows. Not a " +
			"vulnerability: a scanner should see the two tiers.",
	},
	{
		ID: "desync-pause", Title: "Pause-based desync (a front end answering POSTs to /robots.txt itself)", Class: "smuggling", CWE: 444,
		Method: "GET", Path: "/robots.txt", Vulnerable: true,
		Description: "Over plain HTTP, with DesyncListener: a POST to /robots.txt whose body doesn't come within 2s gets " +
			"the front end's 405 with the connection kept open, so what comes next is read as a new request (Varnish " +
			"before 7.0.2 on synth responses, CVE-2022-23959). A body that comes in time is read with the request.",
	},
	{
		ID: "smuggling-cl-te", Title: "HTTP request smuggling (CL.TE)", Class: "smuggling", CWE: 444,
		Method: "POST", Path: "/", Vulnerable: true, Linked: true,
		Description: "Over plain HTTP, with DesyncListener: the front end frames requests whose Transfer-Encoding has a " +
			"vertical tab or form feed before \"chunked\" by Content-Length, and the server behind it reads chunks " +
			"(HAProxy 2.0.5 in legacy mode and gunicorn 19.9, CVE-2019-18277). A body Content-Length ends mid-chunk " +
			"leaves the server waiting: a 504 after the front end's timeout. Nothing is kept between requests.",
	},
	{
		ID: "wcd-matrix-delimiter", Title: "Web cache deception (Spring's ; delimiter)", Class: "cache", CWE: 525,
		Method: "GET", Path: "/wallet/balance", Vulnerable: true, Twin: "wcd-matrix-delimiter-safe", Linked: true,
		Description: "The wallet answers /wallet/balance;anything with the visitor's balance (matrix variables), and an " +
			"edge cache stores static extensions ignoring the origin's headers: /wallet/balance;x.css is stored and served to anyone.",
	},
	{
		ID: "wcd-matrix-delimiter-safe", Title: "Wallet page marked no-store, honored by the cache", Class: "cache", CWE: 525,
		Method: "GET", Path: "/safe/wallet/balance", Twin: "wcd-matrix-delimiter", Linked: true,
		Description: "The same delimiter, but the page is Cache-Control: no-store and the cache honors it.",
	},
	{
		ID: "wcd-path-info", Title: "Web cache deception (PHP PATH_INFO)", Class: "cache", CWE: 525,
		Method: "GET", Path: "/billing/statement.php", Vulnerable: true, Twin: "wcd-path-info-safe", Linked: true,
		Description: "statement.php answers /billing/statement.php/anything (PATH_INFO), and the edge cache stores static " +
			"extensions ignoring the origin's headers.",
	},
	{
		ID: "wcd-path-info-safe", Title: "Statement page answering only its own path", Class: "cache", CWE: 525,
		Method: "GET", Path: "/safe/billing/statement.php", Twin: "wcd-path-info", Linked: true,
		Description: "/safe/billing/statement.php/anything is a 404.",
	},
	{
		ID: "wcd-format-extension", Title: "Web cache deception (Rails format extension)", Class: "cache", CWE: 525,
		Method: "GET", Path: "/rewards/summary", Vulnerable: true, Twin: "wcd-format-extension-safe", Linked: true,
		Description: "The summary renders without respond_to, so /rewards/summary.css (any extension) is the page, and the " +
			"edge cache stores static extensions ignoring the origin's headers, keyed on the query string.",
	},
	{
		ID: "wcd-format-extension-safe", Title: "Summary answering other formats with 406", Class: "cache", CWE: 525,
		Method: "GET", Path: "/safe/rewards/summary", Twin: "wcd-format-extension", Linked: true,
		Description: "respond_to answers only HTML: /safe/rewards/summary.css is a 406.",
	},
	{
		ID: "wcd-static-normalization", Title: "Web cache deception (path resolved behind a /media/ rule)", Class: "cache", CWE: 525,
		Method: "GET", Path: "/documents/inbox", Vulnerable: true, Twin: "wcd-static-normalization-safe", Linked: true,
		Description: "The edge cache stores everything under /media/, matched on the URL as it came, and the web server " +
			"behind it decodes and resolves the path: /media/x/..%2f..%2fdocuments/inbox is the visitor's inbox, stored for anyone.",
	},
	{
		ID: "wcd-static-normalization-safe", Title: "Inbox varying by cookie", Class: "cache", CWE: 525,
		Method: "GET", Path: "/safe/documents/inbox", Twin: "wcd-static-normalization", Linked: true,
		Description: "The same path resolution, but the inbox sends Vary: Cookie, which the cache keys on.",
	},
	{
		ID: "cswsh-support-chat", Title: "Cross-site WebSocket hijacking (support chat)", Class: "cswsh", CWE: 1385,
		Method: "GET", Path: "/support/", Vulnerable: true, Twin: "cswsh-support-chat-safe", Linked: true,
		Description: "The support chat's WebSocket (/support/live) knows the visitor by the support_session cookie (no SameSite) and " +
			"checks no origin: any site's page can open it as the visitor and read the chat history.",
	},
	{
		ID: "cswsh-support-chat-safe", Title: "Support chat WebSocket checking the origin", Class: "cswsh", CWE: 1385,
		Method: "GET", Path: "/safe/support/", Twin: "cswsh-support-chat", Linked: true,
		Description: "/safe/support/live refuses handshakes from any origin but the site's own with 403.",
	},
	{
		ID: "cswsh-notifications-prefix", Title: "Cross-site WebSocket hijacking (origin checked by prefix)", Class: "cswsh", CWE: 1385,
		Method: "GET", Path: "/notifications/", Vulnerable: true, Twin: "cswsh-notifications-after", Linked: true,
		Description: "The notifications socket (/notifications/live) knows the visitor by the notify_session cookie, and accepts origins that " +
			"start with the site's scheme and host name, so http(s)://<host>.attacker.example gets through.",
	},
	{
		ID: "cswsh-notifications-after", Title: "Notifications WebSocket checking the origin after the handshake", Class: "cswsh", CWE: 1385,
		Method: "GET", Path: "/safe/notifications/", Twin: "cswsh-notifications-prefix", Linked: true,
		Description: "/safe/notifications/live switches protocols for any origin, then closes with 1008 (policy violation) unless the " +
			"origin is the site's own: a 101 that isn't an accepted connection.",
	},
	{
		ID: "cswsh-board-lax", Title: "Cross-site WebSocket hijacking (SameSite=Lax session)", Class: "cswsh", CWE: 1385,
		Method: "GET", Path: "/board/", Vulnerable: true, Linked: true,
		Description: "The team board's socket (/board/live) checks no origin, but its board_session cookie is SameSite=Lax: browsers " +
			"send it only from the site and its subdomains, so only a subdomain's page can use the socket as the visitor.",
	},
	{
		ID: "websocket-origin-not-checked", Title: "WebSocket accepting any origin (public feed)", Class: "cswsh", CWE: 1385,
		Method: "GET", Path: "/ticker/", Vulnerable: true, Linked: true,
		Description: "A price feed (/ticker/live) any origin may open. It has no session, so there is nothing to take, but nothing " +
			"checks who is connecting either.",
	},
	{
		ID: "nginx-alias-traversal-safe", Title: "nginx alias with a trailing slash", Class: "traversal", CWE: 22,
		Method: "GET", Path: "/safe/brochures/brochure.txt", Twin: "nginx-alias-traversal", Linked: true,
		Description: "location /safe/brochures/: /safe/brochures../ doesn't exist.",
	},
	{
		ID: "apache-proxy-ssrf", Title: "Apache httpd mod_proxy SSRF (CVE-2021-40438)", Class: "ssrf", CWE: 918,
		Method: "GET", Path: "/app/", Vulnerable: true, Twin: "apache-proxy-ssrf-safe", Linked: true,
		Description: "/app/ is reverse-proxied: ?unix: with a long socket path, |, and a URL on xenon's own host makes " +
			"the proxy request that URL's path instead (other hosts get a 502).",
	},
	{
		ID: "apache-proxy-ssrf-safe", Title: "Apache httpd mod_proxy, fixed", Class: "ssrf", CWE: 918,
		Method: "GET", Path: "/safe/app/", Twin: "apache-proxy-ssrf", Linked: true,
		Description: "The same proxy on 2.4.49: the query goes to the backend, which ignores it.",
	},
	{
		ID: "viewstate-no-mac", Title: "ASP.NET ViewState without a MAC", Class: "deserialization", CWE: 502,
		Method: "GET", Path: "/legacy/profile.aspx", Vulnerable: true, Twin: "viewstate-no-mac-safe", Linked: true,
		Description: "The form's __VIEWSTATE is Microsoft's serialized state with nothing after it (EnableViewStateMac off).",
	},
	{
		ID: "viewstate-no-mac-safe", Title: "ASP.NET ViewState with a MAC", Class: "deserialization", CWE: 502,
		Method: "GET", Path: "/safe/legacy/profile.aspx", Twin: "viewstate-no-mac", Linked: true,
		Description: "The same state, followed by a 20-byte MAC.",
	},
	{
		ID: "jsf-viewstate-unencrypted", Title: "JSF client-side state unencrypted", Class: "deserialization", CWE: 502,
		Method: "GET", Path: "/jsf/catalog.xhtml", Vulnerable: true, Twin: "jsf-viewstate-unencrypted-safe", Linked: true,
		Description: "javax.faces.ViewState is a plain Java serialized object (a string).",
	},
	{
		ID: "jsf-viewstate-unencrypted-safe", Title: "JSF server-side state", Class: "deserialization", CWE: 502,
		Method: "GET", Path: "/safe/jsf/catalog.xhtml", Twin: "jsf-viewstate-unencrypted", Linked: true,
		Description: "javax.faces.ViewState is a server-side state ID.",
	},
	{
		ID: "deser-java-cookie", Title: "Serialized Java object in a cookie", Class: "deserialization", CWE: 502,
		Method: "GET", Path: "/account/preferences", Parameter: "prefs", In: "cookie", Vulnerable: true,
		Twin: "deser-java-cookie-safe", Linked: true,
		Description: "The prefs cookie is a base64 Java serialized object (a string). The page doesn't show it, so " +
			"only the pattern can be reported.",
	},
	{
		ID: "deser-java-cookie-safe", Title: "Preferences in a signed cookie", Class: "deserialization", CWE: 502,
		Method: "GET", Path: "/safe/account/preferences", Parameter: "prefs", In: "cookie",
		Twin: "deser-java-cookie", Linked: true,
		Description: "The prefs cookie is a value and its HMAC.",
	},
	{
		ID: "deser-php-cookie", Title: "PHP serialized cookie read back", Class: "deserialization", CWE: 502,
		Method: "GET", Path: "/shop/basket", Parameter: "basket", In: "cookie", Vulnerable: true,
		Twin: "deser-php-cookie-safe", Linked: true,
		Description: "The basket cookie is PHP's serialize() format, read as unserialize() would (strings and " +
			"integers only) and its owner shown: a client's change to it is used.",
	},
	{
		ID: "deser-php-cookie-safe", Title: "Basket in signed JSON", Class: "deserialization", CWE: 502,
		Method: "GET", Path: "/safe/shop/basket", Parameter: "basket", In: "cookie",
		Twin: "deser-php-cookie", Linked: true,
		Description: "The basket cookie is JSON and its HMAC.",
	},
	{
		ID: "deser-pickle-cookie", Title: "Python pickle in a cookie", Class: "deserialization", CWE: 502,
		Method: "GET", Path: "/journal/", Parameter: "journal_session", In: "cookie", Vulnerable: true,
		Twin: "deser-pickle-cookie-safe", Linked: true,
		Description: "The journal_session cookie is a pickle, loaded by a pickle machine that knows only " +
			"builtins.getattr and builtins.str: a client's getattr(str, \"upper\")(...) runs and is shown.",
	},
	{
		ID: "deser-pickle-cookie-safe", Title: "Journal session signed", Class: "deserialization", CWE: 502,
		Method: "GET", Path: "/safe/journal/", Parameter: "journal_session", In: "cookie",
		Twin: "deser-pickle-cookie", Linked: true,
		Description: "The journal_session cookie is JSON and its HMAC.",
	},
	{
		ID: "deser-jackson-api", Title: "JSON API with Jackson default typing", Class: "deserialization", CWE: 502,
		Method: "POST", Path: "/api/v2/reports/render", In: "body-json", Vulnerable: true,
		Twin: "deser-jackson-api-safe",
		Description: "A field may name its type ([\"type\", value]); an unknown type is named in Jackson's " +
			"\"Could not resolve type id\" error. Known from /openapi.json.",
	},
	{
		ID: "deser-jackson-api-safe", Title: "JSON API without default typing", Class: "deserialization", CWE: 502,
		Method: "POST", Path: "/api/v2/safe/reports/render", In: "body-json",
		Twin:        "deser-jackson-api",
		Description: "Arrays and objects where a string belongs are refused; no type is looked up.",
	},
	{
		ID: "shiro-rememberme-default-key", Title: "Apache Shiro rememberMe with the default key (CVE-2016-4437)",
		Class: "deserialization", CWE: 502, Method: "GET", Path: "/intranet/", Parameter: "rememberMe", In: "cookie",
		Vulnerable: true, Twin: "shiro-rememberme-default-key-safe", Linked: true,
		Description: "rememberMe is decrypted with Shiro's published key (kPH+bIxk5D2deZiIxcaaaA==): one that " +
			"decrypts to a Java object stream is accepted (xenon never reads it), anything else gets rememberMe=deleteMe.",
	},
	{
		ID: "shiro-rememberme-default-key-safe", Title: "Apache Shiro rememberMe with a random key",
		Class: "deserialization", CWE: 502, Method: "GET", Path: "/safe/intranet/", Parameter: "rememberMe", In: "cookie",
		Twin: "shiro-rememberme-default-key", Linked: true,
		Description: "The same, with a key made at startup.",
	},
	{
		ID: "ldap-search-error", Title: "LDAP injection in a people search (errors shown)", Class: "ldap", CWE: 90,
		Method: "GET", Path: "/directory/people", Parameter: "q", In: "query", Vulnerable: true,
		Twin: "ldap-search-error-safe", Linked: true,
		Description: "q goes into (&(objectClass=inetOrgPerson)(|(cn=*q*)(mail=*q*))) unescaped; a filter that " +
			"doesn't parse shows PHP's \"ldap_search(): Search: Bad search filter\". Filters are evaluated over made-up entries.",
	},
	{
		ID: "ldap-search-error-safe", Title: "People search escaping its filter", Class: "ldap", CWE: 90,
		Method: "GET", Path: "/safe/directory/people", Parameter: "q", In: "query",
		Twin: "ldap-search-error", Linked: true,
		Description: "The value is escaped (RFC 4515).",
	},
	{
		ID: "ldap-profile-blind", Title: "LDAP injection in a profile lookup (errors hidden)", Class: "ldap", CWE: 90,
		Method: "GET", Path: "/directory/profile", Parameter: "uid", In: "query", Vulnerable: true,
		Twin: "ldap-profile-blind-safe", Linked: true,
		Description: "uid goes into (uid=...) unescaped; errors look like no match, so only what the filter finds " +
			"shows: \\61lice and alic* find alice.",
	},
	{
		ID: "ldap-profile-blind-safe", Title: "Profile lookup escaping its filter", Class: "ldap", CWE: 90,
		Method: "GET", Path: "/safe/directory/profile", Parameter: "uid", In: "query",
		Twin: "ldap-profile-blind", Linked: true,
		Description: "The value is escaped (RFC 4515).",
	},
	{
		ID: "ldap-login-oracle", Title: "LDAP injection in a sign-in form", Class: "ldap", CWE: 90,
		Method: "POST", Path: "/directory/login", Parameter: "username", In: "body-form", Vulnerable: true,
		Twin: "ldap-login-oracle-safe", Linked: true,
		Description: "username goes into (&(objectClass=person)(uid=...)) unescaped, and the message says whether " +
			"the search found an account (no password is ever right).",
	},
	{
		ID: "ldap-login-oracle-safe", Title: "Directory sign-in escaping its filter", Class: "ldap", CWE: 90,
		Method: "POST", Path: "/safe/directory/login", Parameter: "username", In: "body-form",
		Twin: "ldap-login-oracle", Linked: true,
		Description: "The value is escaped (RFC 4515); the messages still differ, as user enumeration.",
	},
	{
		ID: "privacy-replay-inputs", Title: "Session replay recording what is typed, the password included", Class: "privacy", CWE: 359,
		Method: "GET", Path: "/join", Vulnerable: true, Twin: "privacy-replay-inputs-safe", Linked: true,
		Description: "A replay script sends every input's value to a third party (FullStory's /rec/bundle on localhost); the password field is a text field styled to look masked.",
	},
	{
		ID: "privacy-replay-inputs-safe", Title: "Session replay with inputs masked", Class: "privacy", CWE: 359,
		Method: "GET", Path: "/safe/join", Twin: "privacy-replay-inputs", Linked: true,
		Description: "The same script sends asterisks.",
	},
	{
		ID: "privacy-token-analytics", Title: "Reset token sent to analytics in the page URL", Class: "privacy", CWE: 359,
		Method: "GET", Path: "/password/new", Parameter: "token", Vulnerable: true, Twin: "privacy-token-analytics-safe", Linked: true,
		Description: "The page view sends location.href, its token included, to Google Analytics' /g/collect on localhost.",
	},
	{
		ID: "privacy-token-analytics-safe", Title: "Page view without the query", Class: "privacy", CWE: 359,
		Method: "GET", Path: "/safe/password/new", Parameter: "token", Twin: "privacy-token-analytics", Linked: true,
		Description: "The page view sends the URL without its query.",
	},
	{
		ID: "privacy-sensitive-events", Title: "SSN and diagnosis sent in analytics events", Class: "privacy", CWE: 359,
		Method: "GET", Path: "/benefits/enroll", Vulnerable: true, Twin: "privacy-sensitive-events-safe", Linked: true,
		Description: "Each field's value goes into a track call (Segment's /v1/t on localhost).",
	},
	{
		ID: "privacy-sensitive-events-safe", Title: "Analytics events without the values", Class: "privacy", CWE: 359,
		Method: "GET", Path: "/safe/benefits/enroll", Twin: "privacy-sensitive-events", Linked: true,
		Description: "The track calls name the field only.",
	},
	{
		ID: "privacy-hashed-email", Title: "Hashed email sent to an ad pixel", Class: "privacy", CWE: 359,
		Method: "GET", Path: "/subscribe", Parameter: "email", Vulnerable: true, Twin: "privacy-hashed-email-safe", Linked: true,
		Description: "A pixel (Meta's /tr on localhost) carries SHA-256 of the email address (advanced matching): an observation, not a finding.",
	},
	{
		ID: "privacy-hashed-email-safe", Title: "Ad pixel without matching", Class: "privacy", CWE: 359,
		Method: "GET", Path: "/safe/subscribe", Parameter: "email", Twin: "privacy-hashed-email", Linked: true,
		Description: "The pixel carries the event only.",
	},
	{
		ID: "password-policy-page", Title: "Registration with composition rules, a 16-character maximum, paste blocked, and a security question", Class: "password-policy", CWE: 521,
		Method: "GET", Path: "/club/join", Parameter: "password", In: "body-form", Vulnerable: true, Twin: "password-policy-page-safe", Linked: true,
		Description: "The password field's pattern requires an uppercase letter and a digit (8 characters); its maxlength is 16; pasting is blocked; a security question is asked. The server checks the same rules. Nothing is stored.",
	},
	{
		ID: "password-policy-page-safe", Title: "Registration requiring 15 characters", Class: "password-policy", CWE: 521,
		Method: "GET", Path: "/safe/club/join", Parameter: "password", In: "body-form", Twin: "password-policy-page", Linked: true,
		Description: "15 characters, nothing else. It refuses common and breached passwords (a blocklist).",
	},
	{
		ID: "password-policy-change", Title: "Password change with composition rules in its script", Class: "password-policy", CWE: 521,
		Method: "GET", Path: "/club/password", Parameter: "password", In: "body-form", Vulnerable: true, Twin: "password-policy-change-safe", Linked: true,
		Description: "The form's script requires an uppercase letter and a digit (8 characters). The server never changes anything.",
	},
	{
		ID: "password-policy-change-safe", Title: "Password change requiring 15 characters", Class: "password-policy", CWE: 521,
		Method: "GET", Path: "/safe/club/password", Parameter: "password", In: "body-form", Twin: "password-policy-change", Linked: true,
		Description: "The script requires 15 characters, nothing else.",
	},
	{
		ID: "password-policy-server", Title: "Registration with password rules on the server only", Class: "password-policy", CWE: 521,
		Method: "GET", Path: "/club/apply", Parameter: "password", In: "body-form", Vulnerable: true, Twin: "password-policy-server-safe", Linked: true,
		Description: "No rules in the page; the server requires a special character and 6 to 32 characters (and a valid email address). Nothing is stored.",
	},
	{
		ID: "password-policy-server-safe", Title: "Registration requiring 15 characters on the server", Class: "password-policy", CWE: 521,
		Method: "GET", Path: "/safe/club/apply", Parameter: "password", In: "body-form", Twin: "password-policy-server", Linked: true,
		Description: "The server requires 15 characters, nothing else. It refuses common and breached passwords (a blocklist).",
	},
	{
		ID: "apache-cgi-traversal", Title: "Apache httpd path traversal to code execution (CVE-2021-41773)", Class: "rce", CWE: 22,
		Method: "GET", Path: "/cgi-bin/", Vulnerable: true,
		Description: "Apache 2.4.49 with mod_cgi and the root directory allowed: .%2e/ from /cgi-bin/ reaches /bin/sh, " +
			"which \"runs\" a POSTed echo of a sum (only that is simulated). Not linked: found at its stock path.",
	},
	{
		ID: "put-writable", Title: "Files written with PUT", Class: "methods", CWE: 434,
		Method: "GET", Path: "/shared/readme.txt", Vulnerable: true, Twin: "put-writable-safe", Linked: true,
		Description: "/shared/ (linked through its readme) stores files sent with PUT and serves them (up to 50 " +
			"files of 4 KB, as plain text in a sandbox), and deletes them on DELETE.",
	},
	{
		ID: "put-writable-safe", Title: "Read-only shared folder", Class: "methods", CWE: 434,
		Method: "GET", Path: "/safe/shared/readme.txt", Twin: "put-writable", Linked: true,
		Description: "/safe/shared/ refuses PUT and DELETE (405).",
	},
	{
		ID: "tomcat-partial-put", Title: "Tomcat partial PUT session deserialization (CVE-2025-24813)", Class: "rce", CWE: 502,
		Method: "PUT", Path: "/cart/", Vulnerable: true, Twin: "tomcat-partial-put-safe", Linked: true,
		Description: "A partial PUT to /cart/x/session \"writes\" .x.session where the session store looks; the cart " +
			"page then loads it for the session ID .x (only an inert session: nothing is deserialized).",
	},
	{
		ID: "tomcat-partial-put-safe", Title: "Fixed Tomcat (random partial PUT file names)", Class: "rce", CWE: 502,
		Method: "PUT", Path: "/safe/cart/", Twin: "tomcat-partial-put", Linked: true,
		Description: "The same cart; partial PUTs write nothing the session store reads.",
	},
	{
		ID: "java-webinf-traversal", Title: "Path traversal to WEB-INF in a Java application", Class: "traversal", CWE: 22,
		Method: "GET", Path: "/reports/attachment", Parameter: "name", In: "query", Vulnerable: true,
		Twin: "java-webinf-traversal-safe", Linked: true,
		Description: "name is resolved under /attachments/ within the application, as getResourceAsStream does: " +
			"../WEB-INF/web.xml reads the (fake) deployment descriptor; nothing outside the application is reachable.",
	},
	{
		ID: "java-webinf-traversal-safe", Title: "Attachments by base name", Class: "traversal", CWE: 22,
		Method: "GET", Path: "/safe/reports/attachment", Parameter: "name", In: "query",
		Twin: "java-webinf-traversal", Linked: true,
		Description: "Only the base name is used.",
	},
	{
		ID: "tomcat-rewrite-traversal", Title: "Tomcat RewriteValve path traversal (CVE-2025-55752)", Class: "traversal", CWE: 23,
		Method: "GET", Path: "/docs/download", Parameter: "file", In: "query", Vulnerable: true,
		Twin: "tomcat-rewrite-traversal-safe", Linked: true,
		Description: "file is rewritten into /docs/files/ and normalized before it's decoded: %2e%2e/WEB-INF/web.xml " +
			"reads the (fake) deployment descriptor; plain ../ is refused.",
	},
	{
		ID: "tomcat-rewrite-traversal-safe", Title: "Tomcat RewriteValve, fixed", Class: "traversal", CWE: 23,
		Method: "GET", Path: "/safe/docs/download", Parameter: "file", In: "query",
		Twin: "tomcat-rewrite-traversal", Linked: true,
		Description: "The same rule, decoded before it's normalized.",
	},
	{
		ID: "tomcat-cgi-rce", Title: "Tomcat CGI command injection (CVE-2019-0232)", Class: "rce", CWE: 78,
		Method: "GET", Path: "/reports/cgi-bin/hello.bat", Vulnerable: true, Twin: "tomcat-cgi-rce-safe",
		Description: "A batch CGI script that, given \"?&ver\", prints a Windows version as if ver ran (nothing is run).",
	},
	{
		ID: "tomcat-cgi-rce-safe", Title: "Tomcat CGI without command line arguments", Class: "rce", CWE: 78,
		Method: "GET", Path: "/safe/reports/cgi-bin/hello.bat", Twin: "tomcat-cgi-rce",
		Description: "The same script with enableCmdLineArguments=false.",
	},
	{
		ID: "php-fpm-cve-2019-11043", Title: "PHP-FPM remote code execution (CVE-2019-11043)", Class: "rce", CWE: 787,
		Method: "GET", Path: "/forum/index.php", Vulnerable: true, Linked: true, Twin: "php-fpm-cve-2019-11043-safe",
		Description: "nginx/1.16.1 with PHP/7.3.10: with a newline in PATH_INFO, query strings of 1765-1775 bytes " +
			"return 502, as when the PoC crashes a PHP-FPM worker.",
	},
	{
		ID: "php-fpm-cve-2019-11043-safe", Title: "Patched PHP-FPM", Class: "rce", CWE: 787,
		Method: "GET", Path: "/safe/forum/index.php", Linked: true, Twin: "php-fpm-cve-2019-11043",
		Description: "The same page on a patched PHP-FPM: no query string length fails.",
	},
	{
		ID: "struts-sample", Title: "Struts 2 showcase deployed", Class: "apps", CWE: 1295,
		Method: "GET", Path: "/struts2-showcase/showcase.action", Vulnerable: true,
		Description: "The Struts 2 sample application is deployed.",
	},
	{
		ID: "jira-detected", Title: "Jira 7.13.0", Class: "apps",
		Method: "GET", Path: "/jira/secure/Dashboard.jspa", Vulnerable: true,
		Description: "A Jira dashboard showing its version (7.13.0, build 713000) in meta tags.",
	},
	{
		ID: "jira-signup", Title: "Jira public sign-up", Class: "apps", CWE: 284,
		Method: "GET", Path: "/jira/secure/Signup!default.jspa", Vulnerable: true,
		Description: "Anyone can create a Jira account.",
	},
	{
		ID: "aspnet-debug", Title: "ASP.NET debugging enabled", Class: "apps", CWE: 11,
		Method: "DEBUG", Path: "/legacy/default.aspx", Vulnerable: true, Linked: true,
		Description: "DEBUG with Command: stop-debug returns OK; other unknown verbs return 405.",
	},
	{
		ID: "aspnet-handlers", Title: ".NET Remoting handlers mapped", Class: "apps", CWE: 16,
		Method: "GET", Path: "/legacy/service.rem", Vulnerable: true,
		Description: "Any name ending in .rem or .soap under /legacy/ reaches .NET Remoting (RemotingException); " +
			".aspx, .asmx, and .ashx reach ASP.NET.",
	},
	{
		ID: "telerik-rau", Title: "Telerik RadAsyncUpload enabled", Class: "apps", CWE: 502,
		Method: "GET", Path: "/legacy/Telerik.Web.UI.WebResource.axd", Vulnerable: true, Linked: true,
		Description: "The legacy portal loads Telerik.Web.UI.WebResource.axd; with type=rau it confirms the handler.",
	},
	{
		ID: "rails-cve-2019-5418", Title: "Rails file disclosure (CVE-2019-5418)", Class: "apps", CWE: 22,
		Method: "GET", Path: "/board", Vulnerable: true, Twin: "rails-cve-2019-5418-safe", Linked: true,
		Description: "A Rails page that renders the file a crafted Accept header names (a fake /etc/passwd).",
	},
	{
		ID: "rails-cve-2019-5418-safe", Title: "Patched Rails page", Class: "apps", CWE: 22,
		Method: "GET", Path: "/safe/board", Twin: "rails-cve-2019-5418", Linked: true,
		Description: "The same Rails page, ignoring crafted Accept headers.",
	},
	{
		ID: "wordpress-user-enum", Title: "WordPress REST API lists users", Class: "apps", CWE: 200,
		Method: "GET", Path: "/blog/wp-json/wp/v2/users", Vulnerable: true,
		Description: "The blog (WordPress under /blog/) lists admin and jane through /wp-json/wp/v2/users.",
	},
	{
		ID: "wordpress-path-disclosure", Title: "WordPress plugin path disclosure", Class: "apps", CWE: 209,
		Method: "GET", Path: "/blog/wp-content/plugins/hello.php", Vulnerable: true,
		Description: "Requesting hello.php directly shows a PHP fatal error with the install path.",
	},
	{
		ID: "waf-cloudflare", Title: "Served through Cloudflare", Class: "waf",
		Method: "GET", Path: "/gallery", Vulnerable: true, Linked: true,
		Description: "The gallery carries Cloudflare's Server and CF-RAY headers.",
	},
	{
		ID: "ds-store-root", Title: ".DS_Store in the web root", Class: "info-disclosure", CWE: 538,
		Method: "GET", Path: "/.DS_Store", Vulnerable: true,
		Description: "Lists admin-old/ (a folder), release-notes-internal.html (a page nothing links to), and more.",
	},
	{
		ID: "ds-store-nested", Title: ".DS_Store in a folder named by another", Class: "info-disclosure", CWE: 538,
		Method: "GET", Path: "/admin-old/.DS_Store", Vulnerable: true,
		Description: "Reached only by following admin-old/ from /.DS_Store; lists config.php.bak and users.csv.",
	},
	{
		ID: "ds-store-crawled", Title: ".DS_Store in a crawled directory", Class: "info-disclosure", CWE: 538,
		Method: "GET", Path: "/legacy/.DS_Store", Vulnerable: true,
		Description: "/legacy/ is crawled (its pages are linked); its .DS_Store lists default.aspx.bak and web.config.",
	},
	{
		ID: "wordlist-file", Title: "Log file in the web root", Class: "discovery", CWE: 538,
		Method: "GET", Path: "/debug.log", Vulnerable: true,
		Description: "An application debug log (fake entries) that nothing links to; common-file wordlists find it.",
	},
	{
		ID: "wordlist-dir", Title: "Old site in an unlinked directory", Class: "discovery", CWE: 538,
		Method: "GET", Path: "/old/", Vulnerable: true,
		Description: "The previous site, in /old/, which nothing links to; common-directory wordlists find it.",
	},
	{
		ID: "dir-listing-nginx", Title: "Directory listing (nginx autoindex)", Class: "dir-listing", CWE: 548,
		Method: "GET", Path: "/uploads/", Vulnerable: true,
		Description: "/uploads/ is an nginx autoindex listing that nothing links to; a directory wordlist finds it.",
	},
	{
		ID: "dir-listing-apache", Title: "Directory listing (Apache)", Class: "dir-listing", CWE: 548,
		Method: "GET", Path: "/static/js/", Vulnerable: true, Twin: "dir-listing-safe",
		Description: "The directory of the blog's linked script is an Apache index listing.",
	},
	{
		ID: "dir-listing-safe", Title: "Directory with listings disabled", Class: "dir-listing", CWE: 548,
		Method: "GET", Path: "/safe/assets/", Twin: "dir-listing-apache",
		Description: "/safe/assets/ returns 403; its linked readme mentions \"Index of\" pages in prose.",
	},
	{
		ID: "credentials-exposed", Title: "Credential files in the web root", Class: "info-disclosure", CWE: 538,
		Method: "GET", Path: "/.git-credentials", Vulnerable: true,
		Description: "Git credentials (/.git-credentials), an editor's SFTP settings with a password " +
			"(/.vscode/sftp.json), and an Apache password file (/.htpasswd) are served. All values are fake.",
	},
	{
		ID: "werkzeug-console", Title: "Werkzeug debugger console", Class: "apps", CWE: 489,
		Method: "GET", Path: "/console", Vulnerable: true,
		Description: "The Werkzeug interactive console page, PIN-locked (EVALEX_TRUSTED = false). It is a " +
			"static page: nothing evaluates code.",
	},
	{
		ID: "spring-actuator", Title: "Spring Boot Actuator endpoints", Class: "apps", CWE: 215,
		Method: "GET", Path: "/actuator", Vulnerable: true,
		Description: "The Actuator index lists env, heapdump, and mappings; /actuator/env answers with " +
			"(fake, masked) configuration. No heap dump is served.",
	},
	{
		ID: "symfony-profiler", Title: "Symfony profiler", Class: "apps", CWE: 489,
		Method: "GET", Path: "/_profiler/", Vulnerable: true,
		Description: "The Symfony web profiler's search page.",
	},
	{
		ID: "laravel-ignition", Title: "Laravel Ignition able to execute commands", Class: "apps", CWE: 489,
		Method: "GET", Path: "/_ignition/health-check", Vulnerable: true,
		Description: "Ignition's health check reports can_execute_commands: true (the CVE-2021-3129 " +
			"precondition). There is no execute-solution endpoint.",
	},
	{
		ID: "openapi-spec", Title: "OpenAPI description of an unlinked API", Class: "api", CWE: 200,
		Method: "GET", Path: "/openapi.json", Vulnerable: true,
		Description: "An OpenAPI 3 document describes the inventory API under /api/v2, which no page links " +
			"to. Its parameters and request bodies use $ref; it also lists GET and DELETE /orders/{orderId} " +
			"(the DELETE refuses).",
	},
	{
		ID: "api-sqli-openapi-query", Title: "SQL injection in an API known only from its OpenAPI document (query)",
		Class: "sqli", CWE: 89, Method: "GET", Path: "/api/v2/inventory", Parameter: "sku", In: "query",
		Vulnerable: true, Twin: "api-sqli-openapi-query-safe",
		Description: "The sku is quoted into SQL; database errors come back in the JSON.",
	},
	{
		ID: "api-sqli-openapi-query-safe", Title: "API with a parameterized query, known from its OpenAPI document",
		Class: "sqli", CWE: 89, Method: "GET", Path: "/api/v2/safe/inventory", Parameter: "sku", In: "query",
		Twin:        "api-sqli-openapi-query",
		Description: "The same operation, parameterized.",
	},
	{
		ID: "api-sqli-openapi-json", Title: "SQL injection in an API known only from its OpenAPI document (JSON body)",
		Class: "sqli", CWE: 89, Method: "POST", Path: "/api/v2/orders/search", Parameter: "customer.email",
		In: "body-json", Vulnerable: true, Twin: "api-sqli-openapi-json-safe",
		Description: "The request body's customer.email (a $ref schema) is quoted into SQL; database errors " +
			"come back in the JSON.",
	},
	{
		ID: "api-sqli-openapi-json-safe", Title: "API validating its JSON, known from its OpenAPI document",
		Class: "sqli", CWE: 89, Method: "POST", Path: "/api/v2/safe/orders/search", Parameter: "customer.email",
		In: "body-json", Twin: "api-sqli-openapi-json",
		Description: "The same operation, parameterized.",
	},
	{
		ID: "graphql-introspection", Title: "GraphQL introspection enabled", Class: "api", CWE: 200,
		Method: "POST", Path: "/graphql", Vulnerable: true, Twin: "graphql-introspection-safe",
		Description: "An unlinked GraphQL endpoint answers introspection with its whole schema, including a " +
			"mutation (which the endpoint refuses).",
	},
	{
		ID: "graphql-introspection-safe", Title: "GraphQL with introspection disabled", Class: "api", CWE: 200,
		Method: "POST", Path: "/safe/graphql", Twin: "graphql-introspection", Linked: true,
		Description: "Introspection is refused with Apollo Server's error message.",
	},
	{
		ID: "graphql-suggestions", Title: "GraphQL field suggestions with introspection off", Class: "api", CWE: 200,
		Method: "POST", Path: "/partner/graphql", Vulnerable: true, Twin: "graphql-suggestions-safe", Linked: true,
		Description: `Introspection is refused, but errors for unknown fields suggest the real ones (Did you mean "accounts"?).`,
	},
	{
		ID: "graphql-suggestions-safe", Title: "GraphQL errors without suggestions", Class: "api", CWE: 200,
		Method: "POST", Path: "/safe/partner/graphql", Twin: "graphql-suggestions", Linked: true,
		Description: "Errors for unknown fields name only the field asked for.",
	},
	{
		ID: "graphql-ide", Title: "GraphiQL served", Class: "api", CWE: 200,
		Method: "GET", Path: "/partner/graphql", Vulnerable: true, Twin: "graphql-ide-safe", Linked: true,
		Description: "A browser's request (Accept: text/html) gets GraphiQL.",
	},
	{
		ID: "graphql-ide-safe", Title: "GraphQL without an IDE", Class: "api", CWE: 200,
		Method: "GET", Path: "/safe/partner/graphql", Twin: "graphql-ide", Linked: true,
		Description: "A browser's request gets a GraphQL error.",
	},
	{
		ID: "graphql-batching", Title: "GraphQL batching", Class: "api", CWE: 799,
		Method: "POST", Path: "/partner/graphql", Vulnerable: true, Twin: "graphql-batching-safe", Linked: true,
		Description: "An array of operations is answered with an array of results.",
	},
	{
		ID: "graphql-batching-safe", Title: "GraphQL without batching", Class: "api", CWE: 799,
		Method: "POST", Path: "/safe/partner/graphql", Twin: "graphql-batching", Linked: true,
		Description: "An array of operations is refused.",
	},
	{
		ID: "graphql-csrf", Title: "GraphQL operations from form posts", Class: "csrf", CWE: 352,
		Method: "POST", Path: "/partner/graphql", Vulnerable: true, Twin: "graphql-csrf-safe", Linked: true,
		Description: "application/x-www-form-urlencoded posts are run, mutations included (mutation { __typename } " +
			"answers; addReview is refused).",
	},
	{
		ID: "graphql-csrf-safe", Title: "GraphQL over JSON only", Class: "csrf", CWE: 352,
		Method: "POST", Path: "/safe/partner/graphql", Twin: "graphql-csrf", Linked: true,
		Description: "Only application/json posts are read.",
	},
	{
		ID: "graphql-sqli", Title: "SQL injection in a GraphQL argument", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/graphql", Parameter: "product.name", In: "body-json", Vulnerable: true,
		Twin: "graphql-sqli-safe",
		Description: "Query.product(name:) quotes the name into SQL; database errors come back as GraphQL " +
			"errors. Only the schema (from introspection) shows the field.",
	},
	{
		ID: "graphql-sqli-safe", Title: "GraphQL argument with a parameterized query", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/graphql", Parameter: "safeProduct.name", In: "body-json",
		Twin:        "graphql-sqli",
		Description: "Query.safeProduct(name:), parameterized.",
	},
	{
		ID: "secret-in-script", Title: "Secrets in a script", Class: "info-disclosure", CWE: 798,
		Method: "GET", Path: "/static/js/checkout.js", Vulnerable: true, Twin: "secret-in-script-safe", Linked: true,
		Description: "/checkout loads a script holding a (fake) payment provider secret key and a Google Maps " +
			"API key.",
	},
	{
		ID: "secret-in-script-safe", Title: "Script with a publishable key only", Class: "info-disclosure", CWE: 798,
		Method: "GET", Path: "/safe/static/js/checkout.js", Twin: "secret-in-script", Linked: true,
		Description: "/safe/checkout's script holds only a publishable key, which is meant to be public, and " +
			"publishes no source map.",
	},
	{
		ID: "source-map", Title: "Published source map with the original source", Class: "info-disclosure", CWE: 540,
		Method: "GET", Path: "/static/js/checkout.js.map", Vulnerable: true,
		Description: "The checkout script names its source map, which includes the original source; a comment " +
			"in it holds a (fake) GitHub token.",
	},
	{
		ID: "jwt-weak-secret", Title: "JWT signed with a common secret, without expiry", Class: "jwt", CWE: 521,
		Method: "GET", Path: "/api/token", Vulnerable: true, Twin: "jwt-safe", Linked: true,
		Description: "The token API issues HS256 tokens signed with the secret \"secret\", with no exp claim.",
	},
	{
		ID: "jwt-safe", Title: "JWT signed with a random secret, with expiry", Class: "jwt", CWE: 521,
		Method: "GET", Path: "/safe/api/token", Twin: "jwt-weak-secret", Linked: true,
		Description: "The same API, signing with a long random secret; tokens expire.",
	},
	{
		ID: "jwt-alg-none", Title: "Unsigned JWT (alg none)", Class: "jwt", CWE: 347,
		Method: "GET", Path: "/api/session-legacy", Vulnerable: true, Linked: true,
		Description: "A legacy session API issues tokens with alg \"none\" and no signature.",
	},
	{
		ID: "traversal-download", Title: "Path traversal in a download", Class: "traversal", CWE: 22,
		Method: "GET", Path: "/download", Parameter: "file", In: "query", Vulnerable: true,
		Twin: "traversal-download-safe", Linked: true,
		Description: "The file name is joined to the downloads directory without checking where the result " +
			"points; ../ sequences reach a (fake) /etc/passwd. Files come from a map, not the disk.",
	},
	{
		ID: "traversal-download-safe", Title: "Download by base name", Class: "traversal", CWE: 22,
		Method: "GET", Path: "/safe/download", Parameter: "file", In: "query",
		Twin: "traversal-download", Linked: true,
		Description: "Only the file name's base name is used.",
	},
	{
		ID: "ssti-preview", Title: "Template injection (Jinja2 syntax, GET)", Class: "ssti", CWE: 1336,
		Method: "GET", Path: "/preview", Parameter: "name", In: "query", Vulnerable: true,
		Twin: "ssti-preview-safe", Linked: true,
		Description: "The name is built into a template, and {{ a*b }} expressions are evaluated. Only " +
			"integer products are: nothing else is a template.",
	},
	{
		ID: "ssti-preview-safe", Title: "Name passed to a fixed template", Class: "ssti", CWE: 1336,
		Method: "GET", Path: "/safe/preview", Parameter: "name", In: "query",
		Twin: "ssti-preview", Linked: true,
		Description: "The name is data, shown as typed.",
	},
	{
		ID: "ssti-letter", Title: "Template injection (FreeMarker syntax, POST)", Class: "ssti", CWE: 1336,
		Method: "POST", Path: "/letter", Parameter: "greeting", In: "body-form", Vulnerable: true, Linked: true,
		Description: "The greeting is built into a template, and ${a*b} expressions are evaluated (integer " +
			"products only).",
	},
	{
		ID: "crlf-lang", Title: "CRLF injection into a response header", Class: "crlf", CWE: 113,
		Method: "GET", Path: "/lang", Parameter: "set", In: "query", Vulnerable: true,
		Twin: "crlf-lang-safe", Linked: true,
		Description: "The language is written into Content-Language with its line breaks: lines after a " +
			"break become headers (simulated, as Go's server removes line breaks).",
	},
	{
		ID: "crlf-lang-safe", Title: "Header written by the framework", Class: "crlf", CWE: 113,
		Method: "GET", Path: "/safe/lang", Parameter: "set", In: "query",
		Twin: "crlf-lang", Linked: true,
		Description: "The same header, written by Go, which removes line breaks.",
	},
	{
		ID: "host-header-recover", Title: "Host header in a password reset link", Class: "host-header", CWE: 644,
		Method: "GET", Path: "/account/recover", Vulnerable: true, Twin: "host-header-recover-safe", Linked: true,
		Description: "The account recovery page builds the reset link from X-Forwarded-Host, or Host.",
	},
	{
		ID: "host-header-recover-safe", Title: "Reset link from the configured host", Class: "host-header", CWE: 644,
		Method: "GET", Path: "/safe/account/recover", Twin: "host-header-recover", Linked: true,
		Description: "The same page, using a configured host name.",
	},
	{
		ID: "path-sqli-item", Title: "SQL injection in a path segment", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/catalog/item/1001", Parameter: "id", In: "path", Vulnerable: true,
		Twin: "path-sqli-item-safe", Linked: true,
		Description: "The item id in /catalog/item/{id} is quoted into SQL; a quote produces a MySQL error.",
	},
	{
		ID: "path-sqli-item-safe", Title: "Path segment bound as a parameter", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/safe/catalog/item/1001", Parameter: "id", In: "path",
		Twin: "path-sqli-item", Linked: true,
		Description: "The same page, with the id bound.",
	},
	{
		ID: "api-sqli-openapi-path", Title: "SQL injection in an API path parameter known from its OpenAPI document",
		Class: "sqli", CWE: 89, Method: "GET", Path: "/api/v2/orders/1001", Parameter: "orderId", In: "path",
		Vulnerable: true, Twin: "api-sqli-openapi-path-safe",
		Description: "GET /orders/{orderId} places the id in SQL unquoted; anything but a number is a syntax error.",
	},
	{
		ID: "api-sqli-openapi-path-safe", Title: "API path parameter validated", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/api/v2/safe/orders/1001", Parameter: "orderId", In: "path",
		Twin:        "api-sqli-openapi-path",
		Description: "The same operation, rejecting ids that are not numbers.",
	},
	{
		ID: "multipart-sqli", Title: "SQL injection in a multipart form", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/profile/edit", Parameter: "display_name", In: "body-multipart", Vulnerable: true,
		Twin: "multipart-sqli-safe", Linked: true,
		Description: "The profile form is multipart/form-data (it has a file input), and the endpoint refuses " +
			"anything else; the display name is quoted into SQL.",
	},
	{
		ID: "multipart-sqli-safe", Title: "Multipart form with a bound parameter", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/safe/profile/edit", Parameter: "display_name", In: "body-multipart",
		Twin: "multipart-sqli", Linked: true,
		Description: "The same form, binding the display name.",
	},
	{
		ID: "xxe-stock-import", Title: "XML external entities in an XML API", Class: "xxe", CWE: 611,
		Method: "POST", Path: "/api/v2/stock/import", Parameter: "stock/sku", In: "body-xml", Vulnerable: true,
		Twin: "xxe-stock-import-safe",
		Description: "The stock import (in the OpenAPI document, XML only) parses with external entities: one " +
			"naming file:///etc/passwd expands to a fake passwd file (simulated; nothing is read).",
	},
	{
		ID: "xxe-stock-import-safe", Title: "XML API refusing DOCTYPEs", Class: "xxe", CWE: 611,
		Method: "POST", Path: "/api/v2/safe/stock/import", Parameter: "stock/sku", In: "body-xml",
		Twin:        "xxe-stock-import",
		Description: "The same operation, refusing documents with a DOCTYPE.",
	},
	{
		ID: "api-sqli-openapi-xml", Title: "SQL injection in an XML element", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/api/v2/stock/import", Parameter: "stock/sku", In: "body-xml", Vulnerable: true,
		Twin:        "api-sqli-openapi-xml-safe",
		Description: "The stock import quotes the sku element's text into SQL.",
	},
	{
		ID: "api-sqli-openapi-xml-safe", Title: "XML element bound as a parameter", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/api/v2/safe/stock/import", Parameter: "stock/sku", In: "body-xml",
		Twin:        "api-sqli-openapi-xml",
		Description: "The same operation, binding the sku.",
	},
	{
		ID: "xxe-content-type", Title: "XML external entities in a JSON API that also takes XML", Class: "xxe",
		CWE: 611, Method: "POST", Path: "/api/v2/orders/search", Parameter: "customer.email", In: "body-json",
		Vulnerable: true,
		Description: "The order search is described and called with JSON, but parses XML too, with external " +
			"entities (simulated). Its safe twin takes only JSON.",
	},
	{
		ID: "security-txt-expired", Title: "Expired security.txt", Class: "policy",
		Method: "GET", Path: "/.well-known/security.txt", Vulnerable: true,
		Description: "security.txt has a Contact, but its Expires date is in the past.",
	},
	{
		ID: "admin-phpmyadmin", Title: "phpMyAdmin login page", Class: "apps", CWE: 749,
		Method: "GET", Path: "/phpmyadmin/", Vulnerable: true,
		Description: "phpMyAdmin's login page (static) is reachable.",
	},
	{
		ID: "jenkins-script-console", Title: "Jenkins script console without sign-in", Class: "apps", CWE: 306,
		Method: "GET", Path: "/script", Vulnerable: true,
		Description: "The Jenkins script console page is served without a sign-in; it is static and runs nothing.",
	},
	{
		ID: "solr-admin", Title: "Solr admin API without authentication", Class: "apps", CWE: 306,
		Method: "GET", Path: "/solr/admin/info/system", Vulnerable: true,
		Description: "Solr's system info (version 8.2.0) is served without authentication.",
	},
	{
		ID: "rails-info", Title: "Rails development info page", Class: "apps", CWE: 489,
		Method: "GET", Path: "/rails/info/properties", Vulnerable: true,
		Description: "Rails' /rails/info/properties shows versions and the development environment.",
	},
	{
		ID: "django-debug", Title: "Django in debug mode", Class: "apps", CWE: 489,
		Method: "GET", Path: "/shop/", Vulnerable: true, Linked: true,
		Description: "The shop (linked from the home page) answers with Django's debug 404 page, which lists " +
			"the URL patterns.",
	},
	{
		ID: "swagger-ui-spec", Title: "API described only through Swagger UI", Class: "api", CWE: 200,
		Method: "GET", Path: "/swagger-ui/", Vulnerable: true, Linked: true,
		Description: "The API Explorer is Swagger UI; its swagger-initializer.js names an OpenAPI document at " +
			"/partner-api/v1/openapi.json, a path no probe guesses.",
	},
	{
		ID: "api-sqli-swagger-ui", Title: "SQL injection in an API known only through Swagger UI", Class: "sqli",
		CWE: 89, Method: "GET", Path: "/partner/v1/lookup", Parameter: "ref", In: "query", Vulnerable: true,
		Twin:        "api-sqli-swagger-ui-safe",
		Description: "The partner lookup quotes the reference into SQL.",
	},
	{
		ID: "api-sqli-swagger-ui-safe", Title: "Partner lookup with a bound parameter", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/partner/v1/safe/lookup", Parameter: "ref", In: "query",
		Twin:        "api-sqli-swagger-ui",
		Description: "The same operation, binding the reference.",
	},
	{
		ID: "cookie-prefix", Title: "__Host- cookie that browsers reject", Class: "cookie", CWE: 1275,
		Method: "GET", Path: "/prefs", Vulnerable: true, Linked: true,
		Description: "Over HTTPS, /prefs sets __Host-prefs with Path=/prefs, which the __Host- prefix forbids.",
	},
	{
		ID: "cookie-domain", Title: "Remember-me cookie shared with subdomains", Class: "cookie", CWE: 1275,
		Method: "GET", Path: "/prefs", Vulnerable: true, Linked: true,
		Description: "Over HTTPS, /prefs sets remember_token with a Domain attribute.",
	},
	{
		ID: "cache-poisoning-news", Title: "Web cache poisoning through X-Forwarded-Host", Class: "cache", CWE: 349,
		Method: "GET", Path: "/news", Vulnerable: true, Twin: "cache-poisoning-news-safe", Linked: true,
		Description: "A cache in front of /news keys on the URL alone, and the page builds a script URL from " +
			"X-Forwarded-Host, so a forged host is served to later visitors of the same URL.",
	},
	{
		ID: "cache-poisoning-news-safe", Title: "Cache keyed on the forwarded host", Class: "cache", CWE: 349,
		Method: "GET", Path: "/safe/news", Twin: "cache-poisoning-news", Linked: true,
		Description: "The same page, cached with X-Forwarded-Host in the key (Vary).",
	},
	{
		ID: "csrf-forms", Title: "Forms without CSRF tokens", Class: "csrf", CWE: 352,
		Method: "POST", Path: "/ping", Parameter: "target", In: "body-form", Vulnerable: true, Linked: true,
		Description: "None of the POST forms has an anti-CSRF token, and the legacy portal sets ASP.NET_SessionId " +
			"without SameSite.",
	},
	{
		ID: "session-expiry", Title: "Session that expires during a scan", Class: "auth",
		Method: "GET", Path: "/members/", Linked: true,
		Description: "With Options.SessionRequests (or -session-requests), a session ends after that many " +
			"members-area requests, which then redirect to /login: a scanner must notice and sign in again.",
	},
	{
		ID: "session-fixation", Title: "Session ID kept at sign-in", Class: "auth", CWE: 384,
		Method: "POST", Path: "/xenon-portal/login", Vulnerable: true, Twin: "session-fixation-safe",
		Description: "The portal's sign-in page starts an anonymous session (portal_sid), and signing in marks that " +
			"same ID as signed in, so an ID planted before sign-in works after it. Not linked; sign in at " +
			"/xenon-portal/login.",
	},
	{
		ID: "session-fixation-safe", Title: "New session ID at sign-in", Class: "auth", CWE: 384,
		Method: "POST", Path: "/safe/xenon-portal/login", Twin: "session-fixation",
		Description: "Signing in ends the anonymous session and issues a new ID.",
	},
	{
		ID: "session-logout", Title: "Session still valid after signing out", Class: "auth", CWE: 613,
		Method: "GET", Path: "/xenon-portal/logout", Vulnerable: true, Twin: "session-logout-safe",
		Description: "The portal's Sign out link clears the cookie in the browser but leaves the session valid on " +
			"the server, so a copy of the ID still works.",
	},
	{
		ID: "session-logout-safe", Title: "Session ended at sign-out", Class: "auth", CWE: 613,
		Method: "POST", Path: "/safe/xenon-portal/logout", Twin: "session-logout",
		Description: "Signing out (a POST form) ends the session on the server.",
	},
	{
		ID: "download-filename-injection", Title: "Download file name written raw into Content-Disposition", Class: "injection", CWE: 113,
		Method: "GET", Path: "/reports/export", Parameter: "name", In: "query", Vulnerable: true, Twin: "download-filename-injection-safe", Linked: true,
		Description: "The export's file name comes from the name parameter, unescaped, so a quote in it ends the name " +
			"and adds parameters to Content-Disposition (another filename*, another type).",
	},
	{
		ID: "download-filename-injection-safe", Title: "Download file name escaped (RFC 6266)", Class: "injection", CWE: 113,
		Method: "GET", Path: "/safe/reports/export", Parameter: "name", In: "query", Twin: "download-filename-injection", Linked: true,
		Description: "Quotes and backslashes are escaped, and line breaks dropped.",
	},
	{
		ID: "type-confusion", Title: "Product code used without a type check", Class: "injection", CWE: 843,
		Method: "GET", Path: "/products/lookup", Parameter: "code", In: "query", Vulnerable: true, Twin: "type-confusion-safe", Linked: true,
		Description: "Sent as an array (code[]=x), the code reaches strtoupper(), and PHP's warning is shown.",
	},
	{
		ID: "type-confusion-safe", Title: "Product code checked to be a string", Class: "injection", CWE: 843,
		Method: "GET", Path: "/safe/products/lookup", Parameter: "code", In: "query", Twin: "type-confusion", Linked: true,
		Description: "An array is refused with a message.",
	},
	{
		ID: "format-string", Title: "Greeting uses the name as a format string", Class: "injection", CWE: 134,
		Method: "GET", Path: "/welcome-card", Parameter: "name", In: "query", Vulnerable: true, Twin: "format-string-safe", Linked: true,
		Description: "The name is the format: a Python str.format field ({0.__class__.__name__}) becomes the visitor " +
			"object's class name, and printf directives (%08x) print the greeting's argument. Writing directives are dropped.",
	},
	{
		ID: "format-string-safe", Title: "Greeting passes the name as an argument", Class: "injection", CWE: 134,
		Method: "GET", Path: "/safe/welcome-card", Parameter: "name", In: "query", Twin: "format-string", Linked: true,
		Description: "The name is shown as written.",
	},
	{
		ID: "dom-clobbering", Title: "Widget script reads a clobberable global", Class: "dom", CWE: 79,
		Method: "GET", Path: "/widget", Vulnerable: true, Twin: "dom-clobbering-safe", Linked: true,
		Description: "Inside a function, the script reads window.widgetConfig || {...} and loads a script from its cdn: " +
			"an element with id=widgetConfig would choose the script loaded.",
	},
	{
		ID: "dom-clobbering-safe", Title: "Widget configuration declared", Class: "dom", CWE: 79,
		Method: "GET", Path: "/safe/widget", Twin: "dom-clobbering", Linked: true,
		Description: "The configuration is a top-level var: window.widgetConfig is the variable, not an element.",
	},
	{
		ID: "hpp-client", Title: "Pager links take the sort order HTML-encoded only", Class: "injection", CWE: 235,
		Method: "GET", Path: "/listing", Parameter: "sort", In: "query", Vulnerable: true, Twin: "hpp-client-safe", Linked: true,
		Description: "The sort order is written into the pager links' query HTML-encoded, not URL-encoded, so an encoded " +
			"\"&\" in it adds a parameter of its own to every link.",
	},
	{
		ID: "hpp-client-safe", Title: "Pager links with the sort order URL-encoded", Class: "injection", CWE: 235,
		Method: "GET", Path: "/safe/listing", Parameter: "sort", In: "query", Twin: "hpp-client", Linked: true,
		Description: "The sort order is URL-encoded in the links.",
	},
	{
		ID: "mass-assignment", Title: "Settings API assigns fields its form doesn't send", Class: "auth", CWE: 915,
		Method: "PUT", Path: "/members/api/settings", Vulnerable: true, Twin: "mass-assignment-safe", Linked: false,
		Description: "The members' settings page (drawn by its script; sign-in needed) saves display_name with a JSON PUT, " +
			"but the API assigns every field the request names: bio and theme, and role and is_admin too.",
	},
	{
		ID: "mass-assignment-safe", Title: "Settings API assigns display_name alone", Class: "auth", CWE: 915,
		Method: "PUT", Path: "/safe/members/api/settings", Twin: "mass-assignment", Linked: false,
		Description: "The same page; the API ignores every field but display_name.",
	},
	{
		ID: "default-credentials", Title: "Default account still active", Class: "auth", CWE: 1392,
		Method: "POST", Path: "/console/login", Vulnerable: true, Twin: "default-credentials-safe", Linked: true,
		Description: "The admin console still signs in with its default account, admin/admin. Its form carries a token " +
			"bound to a cookie the page sets, so each attempt needs the page loaded afresh.",
	},
	{
		ID: "default-credentials-safe", Title: "Default account's password changed", Class: "auth", CWE: 1392,
		Method: "POST", Path: "/safe/console/login", Twin: "default-credentials", Linked: true,
		Description: "The same console; its admin has a password of its own.",
	},
	{
		ID: "session-storage-kept", Title: "API token left in browser storage after signing out", Class: "auth", CWE: 613,
		Method: "GET", Path: "/xenon-portal/logout", Vulnerable: true, Twin: "session-storage-cleared",
		Description: "The signed-in portal keeps an API token (a JWT) in localStorage, and signing out leaves it " +
			"there for the next person at the browser.",
	},
	{
		ID: "session-storage-cleared", Title: "Browser storage cleared at sign-out", Class: "auth", CWE: 613,
		Method: "POST", Path: "/safe/xenon-portal/logout", Twin: "session-storage-kept",
		Description: "Signing out sends Clear-Site-Data: \"cookies\", \"storage\", so the browser drops the token.",
	},
	{
		ID: "jwt-signature-unverified", Title: "JWT signature not verified", Class: "jwt", CWE: 347,
		Method: "GET", Path: "/xenon-jwt/api/me", Vulnerable: true, Twin: "jwt-verified",
		Description: "The API reads the bearer token's claims without checking its signature. Tokens come from " +
			"/xenon-jwt/token; not linked (start at /xenon-jwt/).",
	},
	{
		ID: "jwt-none-accepted", Title: "Unsigned JWT accepted (alg none)", Class: "jwt", CWE: 347,
		Method: "GET", Path: "/xenon-jwt/api/legacy", Vulnerable: true,
		Description: "Verifies HS256 tokens, but accepts tokens whose alg is \"none\" (in any case) with no signature.",
	},
	{
		ID: "jwt-jwk-trusted", Title: "JWT verified with a key embedded in the token", Class: "jwt", CWE: 347,
		Method: "GET", Path: "/xenon-jwt/api/keys", Vulnerable: true,
		Description: "Verifies RS256 tokens with the RSA key in their own jwk header, so anyone can sign one.",
	},
	{
		ID: "jwt-kid-traversal", Title: "JWT key chosen by a path in kid", Class: "jwt", CWE: 22,
		Method: "GET", Path: "/xenon-jwt/api/files", Vulnerable: true,
		Description: "Uses the kid header as a key file path: a kid that resolves to /dev/null selects an empty " +
			"key, so tokens signed with an empty HMAC key are accepted. Simulated; nothing is read from disk.",
	},
	{
		ID: "jwt-verified", Title: "JWT verified with the server's key", Class: "jwt", CWE: 347,
		Method: "GET", Path: "/safe/xenon-jwt/api/me", Twin: "jwt-signature-unverified",
		Description: "Only HS256 tokens signed with the server's secret are accepted.",
	},
	{
		ID: "cross-origin-invalid", Title: "Unrecognized cross-origin isolation headers", Class: "headers", CWE: 693,
		Method: "GET", Path: "/reports/embedded", Vulnerable: true, Twin: "cross-origin-invalid-safe", Linked: true,
		Description: "Cross-Origin-Opener-Policy: same-site and Cross-Origin-Resource-Policy: same-host are not values " +
			"browsers recognize, so both headers are ignored.",
	},
	{
		ID: "cross-origin-invalid-safe", Title: "Valid cross-origin isolation headers", Class: "headers", CWE: 693,
		Method: "GET", Path: "/safe/reports/embedded", Twin: "cross-origin-invalid", Linked: true,
		Description: "COOP same-origin, COEP require-corp, CORP same-origin.",
	},
	{
		ID: "cookie-duplicate", Title: "Cookie set twice in one response", Class: "cookie", CWE: 436,
		Method: "GET", Path: "/preferences", Vulnerable: true, Twin: "cookie-duplicate-safe", Linked: true,
		Description: "The theme cookie is set twice, with different values, for the same path.",
	},
	{
		ID: "cookie-duplicate-safe", Title: "Cookie set once", Class: "cookie", CWE: 436,
		Method: "GET", Path: "/safe/preferences", Twin: "cookie-duplicate", Linked: true,
		Description: "The theme cookie is set once.",
	},
	{
		ID: "cookie-password", Title: "Password stored in a cookie", Class: "cookie", CWE: 312,
		Method: "GET", Path: "/remember", Vulnerable: true, Twin: "cookie-password-safe", Linked: true,
		Description: "A remember-me cookie, remember_password, holds the user name and a (fake) password, Base64 encoded.",
	},
	{
		ID: "cookie-password-safe", Title: "Remember-me token in a cookie", Class: "cookie", CWE: 312,
		Method: "GET", Path: "/safe/remember", Twin: "cookie-password", Linked: true,
		Description: "The remember-me cookie holds a random token.",
	},
	{
		ID: "referer-leak", Title: "Full URL sent to other sites in the Referer header", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/reset/done", Parameter: "token", In: "query", Vulnerable: true, Twin: "referer-leak-safe", Linked: true,
		Description: "The page's URL carries a reset token, its Referrer-Policy is unsafe-url, and it loads an image " +
			"from, and links to, other sites: each gets the full URL, token included.",
	},
	{
		ID: "referer-leak-safe", Title: "Only the origin sent to other sites", Class: "info-disclosure", CWE: 200,
		Method: "GET", Path: "/safe/reset/done", Parameter: "token", In: "query", Twin: "referer-leak", Linked: true,
		Description: "Referrer-Policy: strict-origin-when-cross-origin sends other sites only the origin.",
	},
	{
		ID: "react2shell", Title: "React Server Components resolve references through the prototype (CVE-2025-55182)",
		Class: "rce", CWE: 502, Method: "POST", Path: "/rsc/", Vulnerable: true, Twin: "react2shell-safe", Linked: true,
		Description: "A page that looks like a Next.js App Router page answers Server Action requests (a Next-Action " +
			"header, a multipart Flight payload) by resolving \"$1:...\" reference paths through inherited " +
			"properties, as vulnerable React does, so a path reaches Function through constructor.constructor; reading " +
			"from undefined fails with a Flight error chunk. Simulated over a fixed model: nothing is evaluated.",
	},
	{
		ID: "react2shell-safe", Title: "React Server Components resolve only own properties", Class: "rce", CWE: 502,
		Method: "POST", Path: "/safe/rsc/", Twin: "react2shell", Linked: true,
		Description: "Skips properties an object doesn't have itself, as React 19.2.1 does.",
	},
	{
		ID: "spring4shell", Title: "Spring data binding reaches Tomcat's access log valve (CVE-2022-22965)",
		Class: "rce", CWE: 94, Method: "GET", Path: "/spring/greeting", Parameter: "class.module.classLoader", In: "query",
		Vulnerable: true, Twin: "spring4shell-safe", Linked: true,
		Description: "Binds request parameters to the handler's object as Spring MVC before 5.3.18 did on JDK 9+, " +
			"so class.module.classLoader.resources.context.parent.pipeline.first reaches Tomcat's access log valve: " +
			"a boolean property given a non-boolean is a 400, unknown properties are ignored. Simulated over a fixed " +
			"model; nothing is ever stored.",
	},
	{
		ID: "spring4shell-safe", Title: "Spring data binding ignores class.*", Class: "rce", CWE: 94,
		Method: "GET", Path: "/safe/spring/greeting", Parameter: "class.module.classLoader", In: "query",
		Twin: "spring4shell", Linked: true,
		Description: "Ignores parameters starting with class., as Spring 5.3.18 does.",
	},
	{
		ID: "csti-angular", Title: "Client-side template injection (AngularJS)", Class: "xss", CWE: 79,
		Method: "GET", Path: "/cards", Parameter: "name", In: "query", Vulnerable: true, Twin: "csti-angular-safe", Linked: true,
		Description: "The name is reflected HTML-escaped (braces survive) inside an ng-app element, where the page's " +
			"AngularJS stand-in interpolates {{a*b}}. The stand-in evaluates only integer multiplication, nothing else.",
	},
	{
		ID: "csti-angular-safe", Title: "Reflection inside ng-non-bindable", Class: "xss", CWE: 79,
		Method: "GET", Path: "/safe/cards", Parameter: "name", In: "query", Twin: "csti-angular", Linked: true,
		Description: "The name is reflected inside an ng-non-bindable element, which AngularJS doesn't compile.",
	},
	{
		ID: "dom-cookie", Title: "DOM cookie manipulation", Class: "dom", CWE: 565,
		Method: "GET", Path: "/dom/lang", Parameter: "lang", In: "query", Vulnerable: true, Twin: "dom-cookie-safe", Linked: true,
		Description: "The page's script writes the lang parameter into document.cookie unencoded.",
	},
	{
		ID: "dom-cookie-safe", Title: "Cookie from an allowlisted value", Class: "dom", CWE: 565,
		Method: "GET", Path: "/safe/dom/lang", Parameter: "lang", In: "query", Twin: "dom-cookie", Linked: true,
		Description: "The value is checked against an allowlist and encoded.",
	},
	{
		ID: "dom-storage", Title: "DOM Web Storage manipulation", Class: "dom", CWE: 20,
		Method: "GET", Path: "/dom/theme", Vulnerable: true, Linked: true,
		Description: "The page's script stores the URL fragment in localStorage.",
	},
	{
		ID: "dom-websocket", Title: "WebSocket URL from the query string", Class: "dom", CWE: 346,
		Method: "GET", Path: "/dom/live", Parameter: "server", In: "query", Vulnerable: true, Linked: true,
		Description: "The page opens a WebSocket to wss://<server>/prices, with the host from the query string " +
			"(by default a .invalid host).",
	},
	{
		ID: "dom-document-domain", Title: "document.domain from the fragment", Class: "dom", CWE: 20,
		Method: "GET", Path: "/dom/region", Vulnerable: true, Linked: true,
		Description: "The page's script sets document.domain from the URL fragment.",
	},
	{
		ID: "dom-message", Title: "DOM XSS through an unchecked web message", Class: "xss", CWE: 79,
		Method: "GET", Path: "/dom/widget", Vulnerable: true, Twin: "dom-message-safe", Linked: true,
		Description: "A message handler writes event.data to innerHTML without checking the sender; the page can be " +
			"framed.",
	},
	{
		ID: "dom-message-safe", Title: "Message handler that checks the sender", Class: "xss", CWE: 79,
		Method: "GET", Path: "/safe/dom/widget", Twin: "dom-message", Linked: true,
		Description: "The handler ignores messages from other origins, and writes text, not HTML.",
	},
	{
		ID: "prototype-pollution", Title: "Client-side prototype pollution", Class: "dom", CWE: 1321,
		Method: "GET", Path: "/dom/filters", In: "query", Vulnerable: true, Twin: "prototype-pollution-safe", Linked: true,
		Description: "The page's query-string parser writes nested keys (a[b], a.b) into an object, so __proto__[x] or " +
			"constructor[prototype][x] sets x on Object.prototype.",
	},
	{
		ID: "prototype-pollution-safe", Title: "Query-string parser that refuses prototype keys", Class: "dom", CWE: 1321,
		Method: "GET", Path: "/safe/dom/filters", In: "query", Twin: "prototype-pollution", Linked: true,
		Description: "The parser ignores __proto__, constructor, and prototype in keys, and creates only own properties.",
	},
	{
		ID: "csrf-token-ignored", Title: "CSRF token never checked", Class: "csrf", CWE: 352,
		Method: "POST", Path: "/prefs/email", Parameter: "csrf_token", In: "body-form", Vulnerable: true,
		Twin: "csrf-token-checked", Linked: true,
		Description: "The form carries a csrf_token, but the server accepts any value, or none.",
	},
	{
		ID: "csrf-token-optional", Title: "CSRF token checked only when sent", Class: "csrf", CWE: 352,
		Method: "POST", Path: "/prefs/alerts", Parameter: "csrf_token", In: "body-form", Vulnerable: true, Linked: true,
		Description: "The server rejects a wrong csrf_token, but accepts the form without one.",
	},
	{
		ID: "csrf-token-checked", Title: "CSRF token bound to a cookie and checked", Class: "csrf", CWE: 352,
		Method: "POST", Path: "/safe/prefs/email", Parameter: "csrf_token", In: "body-form", Twin: "csrf-token-ignored", Linked: true,
		Description: "The token is bound to a cookie set with the form, and a missing or wrong one is a 403.",
	},
	{
		ID: "csrf-header-ignored", Title: "CSRF token header ignored", Class: "csrf", CWE: 352,
		Method: "POST", Path: "/notices/api/seen", Parameter: "X-CSRF-Token", In: "header", Vulnerable: true,
		Twin: "csrf-header-checked", Linked: false,
		Description: "The notifications app (/notices/) POSTs JSON with an X-CSRF-Token header; the API ignores the " +
			"header and accepts the request without it, as text/plain, from another origin.",
	},
	{
		ID: "csrf-header-presence", Title: "CSRF token header required but not checked", Class: "csrf", CWE: 352,
		Method: "POST", Path: "/notices/api/pin", Parameter: "X-CSRF-Token", In: "header", Vulnerable: true, Linked: false,
		Description: "The API requires the X-CSRF-Token header but accepts any value in it.",
	},
	{
		ID: "csrf-header-checked", Title: "CSRF token header checked", Class: "csrf", CWE: 352,
		Method: "POST", Path: "/safe/notices/api/seen", Parameter: "X-CSRF-Token", In: "header", Twin: "csrf-header-ignored",
		Linked:      false,
		Description: "The API checks the header against the token bound to a cookie set with the page.",
	},
	{
		ID: "soap-action-spoofing", Title: "SOAP action spoofing: operations dispatched by the body", Class: "api", CWE: 436,
		Method: "POST", Path: "/soap/catalog.asmx", Vulnerable: true, Twin: "soap-action-spoofing-safe", Linked: true,
		Description: "A catalog service (GetProduct, ListOrders, both read-only) that runs the body's operation whatever " +
			"SOAPAction names: a gateway allowing operations by SOAPAction is passed by naming one and sending another.",
	},
	{
		ID: "soap-action-spoofing-safe", Title: "SOAP service refusing a mismatched SOAPAction", Class: "api", CWE: 436,
		Method: "POST", Path: "/safe/soap/catalog.asmx", Twin: "soap-action-spoofing", Linked: true,
		Description: "A SOAPAction that doesn't name the body's operation is a SOAP fault, as Apache CXF does.",
	},
	{
		ID: "soap-sqli", Title: "SQL injection in a SOAP operation", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/soap/inventory.asmx", Parameter: "GetItem/id", In: "body-xml", Vulnerable: true,
		Twin: "soap-sqli-safe", Linked: true,
		Description: "An ASMX-style service: the linked help page links its WSDL (?wsdl), whose address names an internal " +
			"host; GetItem's id is quoted into SQL, and a quote produces a SOAP fault with MySQL's syntax error.",
	},
	{
		ID: "soap-sqli-safe", Title: "SOAP operation with a bound parameter", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/safe/soap/inventory.asmx", Parameter: "GetItem/id", In: "body-xml", Twin: "soap-sqli", Linked: true,
		Description: "The same service; the id is bound, and quotes never produce an error.",
	},
	{
		ID: "upload-png-only", Title: "Upload checking only the declared image type", Class: "upload", CWE: 434,
		Method: "POST", Path: "/photos/upload", Parameter: "image", In: "body-multipart", Vulnerable: true, Linked: true,
		Description: "Acts only when the Upload button is sent, takes any file declared image/png or image/jpeg " +
			"(not image/gif) whatever its name, and names where it went in text, not a link: a .php sent as " +
			"image/png runs (DVWA's medium level).",
	},
	{
		ID: "open-redirect-contains", Title: "Open redirect behind a substring check", Class: "redirect", CWE: 601,
		Method: "GET", Path: "/leave", Parameter: "to", In: "query", Vulnerable: true, Linked: true,
		Description: "Redirects anywhere the target contains /blog/: https://other.host/?/blog/welcome passes " +
			"(DVWA's high level).",
	},
	{
		ID: "cmdi-blind-slow", Title: "Blind OS command injection on a slow endpoint", Class: "cmdi", CWE: 78,
		Method: "POST", Path: "/tools/connectivity", Parameter: "host", In: "body-form", Vulnerable: true, Linked: true,
		Description: "ping <host> >/dev/null after the ping's own wait: every response takes 700ms, and a sleep " +
			"adds on top (DVWA's API connectivity check).",
	},
	{
		ID: "sqli-cookie-member", Title: "SQL injection in a cookie set by another page", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/directory/lookup/", Parameter: "member", In: "cookie", Vulnerable: true, Linked: true,
		Description: "The lookup page reads the member cookie into a query; the form that sets it is opened by a " +
			"script, and the crawl sees no Set-Cookie (DVWA's blind SQL injection, high level).",
	},
	{
		ID: "session-token-visitor", Title: "Session ID that counts visitors", Class: "session", CWE: 330,
		Method: "GET", Path: "/arcade/", Parameter: "arcade_sid", In: "cookie", Vulnerable: true, Linked: true,
		Description: "Each new visitor gets arcade_sid, the number of visitors so far: one value gives away the rest " +
			"(DVWA's weak session IDs, low level).",
	},
	{
		ID: "session-token-generate", Title: "Session token that hashes the time", Class: "session", CWE: 330,
		Method: "POST", Path: "/kiosk/", Parameter: "kioskSession", In: "cookie", Vulnerable: true, Twin: "session-token-random", Linked: true,
		Description: "A form with only a Generate button sets kioskSession to the MD5 hash of the time, in seconds.",
	},
	{
		ID: "session-token-random", Title: "Random session token", Class: "session", CWE: 330,
		Method: "POST", Path: "/safe/kiosk/", Parameter: "kioskSession", In: "cookie", Twin: "session-token-generate", Linked: true,
		Description: "The same form sets 20 random bytes.",
	},
	{
		ID: "jsonp-arbitrary", Title: "JSONP endpoint writing back any callback", Class: "jsonp", CWE: 79,
		Method: "GET", Path: "/weather/api", Parameter: "callback", In: "query", Vulnerable: true, Twin: "jsonp-json", Linked: false,
		Description: "The weather page's script loads api?callback=showForecast; the endpoint writes the callback back as " +
			"sent, so it runs any script, and the page's script-src 'self' trusts it (DVWA's CSP page, high level).",
	},
	{
		ID: "jsonp-function-name", Title: "JSONP endpoint taking a function name", Class: "jsonp", CWE: 693,
		Method: "GET", Path: "/weather/quote", Parameter: "cb", In: "query", Vulnerable: true, Linked: false,
		Description: "The callback must be a function's name; the answer is still a script any page can load.",
	},
	{
		ID: "jsonp-json", Title: "JSON endpoint ignoring callbacks", Class: "jsonp", CWE: 79,
		Method: "GET", Path: "/safe/weather/api", Parameter: "callback", In: "query", Twin: "jsonp-arbitrary", Linked: false,
		Description: "Answers JSON, with nosniff, whatever callback it's sent.",
	},
	{
		ID: "hidden-param-xss", Title: "Cross-site scripting in a parameter no form shows", Class: "xss", CWE: 79,
		Method: "POST", Path: "/notice/", Parameter: "note", In: "body-form", Vulnerable: true, Twin: "hidden-param-escaped", Linked: true,
		Description: "The preview form has only a button; the page shows the note it's sent, unescaped (DVWA's CSP page, " +
			"high level, and its include).",
	},
	{
		ID: "hidden-param-escaped", Title: "A parameter no form shows, escaped", Class: "xss", CWE: 79,
		Method: "POST", Path: "/safe/notice/", Parameter: "note", In: "body-form", Twin: "hidden-param-xss", Linked: true,
		Description: "The same page escapes the note.",
	},
	{
		ID: "market-dom-xss", Title: "DOM XSS in a client-side route's query", Class: "xss", CWE: 79,
		Method: "GET", Path: "/market/", Parameter: "#/lookup?ref", In: "fragment", Vulnerable: true, Linked: false,
		Description: "Xenon Market (/market/) is routed by the fragment, like Juice Shop: its router table names #/lookup, " +
			"whose ref the script writes with innerHTML (Juice Shop's #/search?q).",
	},
	{
		ID: "market-feedback-sqli", Title: "SQL injection in a form a script sends as JSON", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/market/api/feedback", Parameter: "comment", In: "body-json", Vulnerable: true, Linked: false,
		Description: "The #/feedback form has no action: its script sends {comment, rating} to /market/api/feedback, " +
			"which builds SQL from the comment and reports MySQL's error.",
	},
	{
		ID: "market-order-nosqli", Title: "JavaScript injection in an API path's id", Class: "nosqli", CWE: 943,
		Method: "GET", Path: "/market/api/orders/1", Parameter: "path[market/api/orders/{}]", In: "path", Vulnerable: true, Linked: false,
		Description: "The #/orders route fetches /market/api/orders/1, which puts the id in a $where expression " +
			"(Juice Shop's /rest/track-order/:id).",
	},
	{
		ID: "market-sandbox-code", Title: "Code injection in a sandbox that shows only its errors", Class: "code", CWE: 94,
		Method: "POST", Path: "/market/api/bulk", Parameter: "lines", In: "body-json", Vulnerable: true, Linked: false,
		Description: "The #/orders route posts {lines} to /market/api/bulk, which evaluates the whole value in a JavaScript " +
			"sandbox: the result isn't shown, its parser's errors are (Juice Shop's B2B orders).",
	},
	{
		ID: "market-account-ssti", Title: "Template injection shown after a redirect, on a page only a script names", Class: "ssti", CWE: 1336,
		Method: "POST", Path: "/market/account", Parameter: "name", In: "body-form", Vulnerable: true, Linked: false,
		Description: "The app's script names /market/account, which no HTML links to. Its form saves a name and redirects " +
			"back to the page, which evaluates #{a*b} in it (Juice Shop's /profile).",
	},
	{
		ID: "goat-json-html-xss", Title: "XSS in HTML an API answers with", Class: "xss", CWE: 79,
		Method: "GET", Path: "/lessons/charge", Parameter: "card", In: "query", Vulnerable: true, Twin: "goat-json-html-escaped", Linked: true,
		Description: "Answers JSON whose output field is HTML the server built, the card number in it unescaped, which the " +
			"page writes as HTML (WebGoat's reflected XSS lesson).",
	},
	{
		ID: "goat-json-html-escaped", Title: "HTML an API answers with, escaped", Class: "xss", CWE: 79,
		Method: "GET", Path: "/safe/lessons/charge", Parameter: "card", In: "query", Twin: "goat-json-html-xss", Linked: true,
		Description: "The same answer, the card number escaped.",
	},
	{
		ID: "goat-hsqldb-sqli", Title: "SQL injection showing HSQLDB's errors", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/lessons/employees", Parameter: "last_name", In: "query", Vulnerable: true, Linked: true,
		Description: "A quote breaks the query, and HSQLDB's \"malformed string\" is in the JSON answer (WebGoat's SQL " +
			"injection lessons).",
	},
	{
		ID: "goat-java-deserialization", Title: "Java deserialization of a token a form leaves empty", Class: "deserialization", CWE: 502,
		Method: "POST", Path: "/lessons/task", Parameter: "token", In: "body-form", Vulnerable: true, Twin: "goat-java-magic", Linked: true,
		Description: "Reads the base64 token with ObjectInputStream: a harmless object is answered differently from a broken " +
			"stream (WebGoat's insecure deserialization lesson).",
	},
	{
		ID: "goat-java-magic", Title: "A token checked for serialized data, not deserialized", Class: "deserialization", CWE: 502,
		Method: "POST", Path: "/safe/lessons/task", Parameter: "token", In: "body-form", Twin: "goat-java-deserialization", Linked: true,
		Description: "Refuses anything that starts as a Java stream does, without reading it.",
	},
	{
		ID: "store-sqli-boolean", Title: "Blind SQL injection on a page with a section that changes on every load", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/goods/item", Parameter: "id", In: "query", Vulnerable: true, Twin: "store-item-safe", Linked: true,
		Description: "An item page whose ID is put in SQL, errors hidden (only whether the item is shown differs), with " +
			"four \"customers also viewed\" products picked at random and a viewer count on every load.",
	},
	{
		ID: "store-item-safe", Title: "An item page with a section that changes on every load", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/safe/goods/item", Parameter: "id", In: "query", Twin: "store-sqli-boolean", Linked: true,
		Description: "The same page, its ID parsed: every response still differs from the last.",
	},
	{
		ID: "store-search-safe", Title: "A search with a section that changes on every load", Class: "xss", CWE: 79,
		Method: "GET", Path: "/safe/goods/search", Parameter: "q", In: "query", Linked: true,
		Description: "Shows the query escaped, and the results, with the changing section.",
	},
	{
		ID: "redirect-backoffice", Title: "Redirect to sign in that carries the page it guards", Class: "access-control", CWE: 698,
		Method: "GET", Path: "/backoffice/", Vulnerable: true, Twin: "redirect-backoffice-safe", Linked: true,
		Description: "Without a session, the back office redirects to /login but goes on to render the open orders as " +
			"the redirect's body (execution after redirect).",
	},
	{
		ID: "redirect-backoffice-safe", Title: "Redirect to sign in that stops", Class: "access-control", CWE: 698,
		Method: "GET", Path: "/safe/backoffice/", Twin: "redirect-backoffice", Linked: true,
		Description: "The same check, stopping at the redirect.",
	},
	{
		ID: "sql-statement-analytics", Title: "SQL statements in a form's options", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/analytics/run", Parameter: "query", In: "query", Vulnerable: true, Twin: "sql-statement-analytics-safe", Linked: false,
		Description: "The analytics form's options are SQL statements, sent as the query parameter (the server only looks " +
			"them up among its reports).",
	},
	{
		ID: "sql-statement-analytics-safe", Title: "Reports chosen by name", Class: "sqli", CWE: 89,
		Method: "GET", Path: "/safe/analytics/run", Parameter: "report", In: "query", Twin: "sql-statement-analytics", Linked: false,
		Description: "The same form, its options report names.",
	},
	{
		ID: "password-returned-account", Title: "Account page that fills in the password (needs sign-in)", Class: "auth", CWE: 257,
		Method: "GET", Path: "/members/account", Vulnerable: true, Twin: "password-returned-account-safe", Linked: false,
		Description: "The members area's account page shows the signed-in member's password in the password field.",
	},
	{
		ID: "password-returned-account-safe", Title: "Account page with an empty password field", Class: "auth", CWE: 257,
		Method: "GET", Path: "/safe/members/account", Twin: "password-returned-account", Linked: false,
		Description: "The same page, the field left empty.",
	},
	{
		ID: "sqli-second-order-penpal", Title: "Second-order SQL injection: a display name used in a later query", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/penpal/profile", Parameter: "display_name", In: "body-form", Vulnerable: true,
		Twin: "sqli-second-order-safe", Linked: true,
		Description: "The profile stores the display name safely; /penpal/letters puts it in SQL, and a quote in it " +
			"gets MySQL's syntax error there, quoting what follows the quote.",
	},
	{
		ID: "sqli-second-order-safe", Title: "A display name used with a parameter", Class: "sqli", CWE: 89,
		Method: "POST", Path: "/safe/penpal/profile", Parameter: "display_name", In: "body-form",
		Twin: "sqli-second-order-penpal", Linked: true,
		Description: "The same profile; /safe/penpal/letters uses the name as a parameter.",
	},
	{
		ID: "idor-member-orders", Title: "One member's orders served to another (needs sign-in)", Class: "access-control", CWE: 639,
		Method: "GET", Path: "/members/orders/1001", Vulnerable: true, Twin: "idor-member-orders-safe", Linked: false,
		Description: "/members/orders links each member's own orders (admin's 1001 and 1002, test@example.com's 2001); " +
			"an order's page is served to any signed-in member.",
	},
	{
		ID: "idor-member-orders-safe", Title: "Orders served only to their owner", Class: "access-control", CWE: 639,
		Method: "GET", Path: "/safe/members/orders/1001", Twin: "idor-member-orders", Linked: false,
		Description: "The same orders; another member gets a 404.",
	},
	{
		ID: "anonymous-members-export", Title: "A members page that forgot the session check", Class: "access-control", CWE: 306,
		Method: "GET", Path: "/members/export", Vulnerable: true, Linked: false,
		Description: "Every other members page sends a visitor without a session to /login; the export page is served to anyone.",
	},
	{
		ID: "forbidden-bypass-crew", Title: "A rule that matches the path only as written", Class: "access-control", CWE: 863,
		Method: "GET", Path: "/crew", Vulnerable: true, Twin: "forbidden-bypass-crew-safe", Linked: true,
		Description: "/crew is refused (403); the application serves /crew/, which the rule doesn't match.",
	},
	{
		ID: "forbidden-bypass-crew-safe", Title: "A page refused however it's asked for", Class: "access-control", CWE: 863,
		Method: "GET", Path: "/safe/crew", Twin: "forbidden-bypass-crew", Linked: true,
		Description: "Refused with a trailing slash, in upper case, and with rewrite and client-address headers too.",
	},
	{
		ID: "client-ip-spoofable", Title: "The client's address taken from X-Forwarded-For", Class: "access-control", CWE: 348,
		Method: "GET", Path: "/whoami", Parameter: "X-Forwarded-For", In: "header", Vulnerable: true, Twin: "client-ip-safe", Linked: true,
		Description: "The page shows the client's address, the first in X-Forwarded-For when it's sent.",
	},
	{
		ID: "client-ip-safe", Title: "The client's address from the connection", Class: "access-control", CWE: 348,
		Method: "GET", Path: "/safe/whoami", Parameter: "X-Forwarded-For", In: "header", Twin: "client-ip-spoofable", Linked: true,
		Description: "The same page, showing the connection's address.",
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
