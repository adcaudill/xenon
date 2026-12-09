package xenon

import (
	"html"
	"net/http"
	"strings"
)

// noScriptCSP keeps the reflected-XSS scenario from executing in browsers
// while leaving the unencoded reflection visible to scanners.
const noScriptCSP = "default-src 'none'; style-src 'unsafe-inline'"

func greetBody(action, name string) string {
	return backLink + `<h1>Greetings</h1>
<form method="get" action="` + action + `">
  <input type="text" name="name" placeholder="Your name" />
  <button type="submit">Greet me</button>
</form>
<div class="alert-info">Hello, ` + name + `!</div>`
}

// greet reflects the name without encoding (scenario xss-reflected-greet).
func (a *app) greet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Greetings", greetBody("/greet", r.URL.Query().Get("name")))
}

// safeGreet encodes the name (scenario xss-greet-safe).
func (a *app) safeGreet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Greetings", greetBody("/safe/greet", html.EscapeString(r.URL.Query().Get("name"))))
}

// escapeAngles encodes only <, >, and &: a common incomplete fix that leaves
// attribute values breakable with a double quote.
var escapeAngles = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func cardBody(action, attr string) string {
	return backLink + `<h1>Profile Card</h1>
<form method="get" action="` + action + `">
  <input type="text" name="color" placeholder="Accent color" />
  <button type="submit">Preview</button>
</form>
<div class="card" data-accent="` + attr + `" style="margin-top:24px; padding:16px; border:2px solid #3a3a7c; border-radius:8px;">
  <strong>Jane Doe</strong><br>Senior Widget Engineer
</div>`
}

// card reflects color into a quoted attribute, encoding angle brackets but
// not quotes (scenario xss-reflected-attr).
func (a *app) card(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Profile Card", cardBody("/card", escapeAngles.Replace(r.URL.Query().Get("color"))))
}

// safeCard fully encodes the attribute value (scenario xss-reflected-attr-safe).
func (a *app) safeCard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Profile Card", cardBody("/safe/card", html.EscapeString(r.URL.Query().Get("color"))))
}

// escapeJSQuotes backslash-escapes quotes and backslashes only: the string
// cannot be broken with a quote, but </script> still ends the script block.
var escapeJSQuotes = strings.NewReplacer(`\`, `\\`, `'`, `\'`, `"`, `\"`)

// escapeJS is a complete JavaScript string escape for HTML script blocks.
var escapeJS = strings.NewReplacer(`\`, `\\`, `'`, `\x27`, `"`, `\x22`, `<`, `\x3c`, `>`, `\x3e`, `&`, `\x26`,
	"\n", `\n`, "\r", `\r`, " ", ` `, " ", ` `)

func welcomeBody(ref string) string {
	return backLink + `<h1>Welcome</h1>
<p>Thanks for visiting! We'd love to know how you found us.</p>
<script>
  var referrer = '` + ref + `';
  var visits = 1;
</script>`
}

// welcome reflects ref into a JavaScript string (scenario xss-reflected-script).
func (a *app) welcome(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Welcome", welcomeBody(escapeJSQuotes.Replace(r.URL.Query().Get("ref"))))
}

// safeWelcome uses a complete JavaScript escape (scenario xss-reflected-script-safe).
func (a *app) safeWelcome(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Welcome", welcomeBody(escapeJS.Replace(r.URL.Query().Get("ref"))))
}

// jsStringEscape escapes for a JavaScript string with \uXXXX, as
// json_encode's JSON_HEX_* flags do: nothing in it can end the string or
// the script, decoded or not.
var jsStringEscape = strings.NewReplacer(`\`, `\\`, `'`, u("0027"), `"`, u("0022"), `<`, u("003c"), `>`, u("003e"), `&`, u("0026"),
	"\n", `\n`, "\r", `\r`)

// u is a JavaScript \uXXXX escape for the hex code hex.
func u(hex string) string { return `\` + "u" + hex }

func voteBody(action, js string) string {
	return backLink + `<h1>Was this review helpful?</h1>
<form method="get" action="` + action + `"><input type="text" name="review" placeholder="Review" /><button>Show</button></form>
<button type="button" onclick="vote('` + js + `')">Yes</button>`
}

// vote HTML-encodes the review into a string in an onclick handler: the
// browser decodes &#39; before it runs the handler, so the string ends
// there (scenario xss-handler-encoded).
func (a *app) vote(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Reviews", voteBody("/vote", html.EscapeString(r.URL.Query().Get("review"))))
}

// safeVote escapes for JavaScript, then for HTML.
func (a *app) safeVote(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Reviews", voteBody("/safe/vote", html.EscapeString(jsStringEscape.Replace(r.URL.Query().Get("review")))))
}

// escapeQuotesAngles escapes quotes and angle brackets for a script string,
// and forgets backslashes.
var escapeQuotesAngles = strings.NewReplacer(`'`, `\'`, `"`, `\"`, "<", `\x3c`, ">", `\x3e`)

func suggestBody(term string) string {
	return backLink + `<h1>Suggestions</h1>
<form method="get"><input type="text" name="term" placeholder="Search" /><button>Suggest</button></form>
<script>
  var term = '` + term + `';
</script>`
}

// suggest puts term in a script string with quotes and angle brackets
// escaped but not backslashes: \' becomes \\', and the quote ends the
// string (scenario xss-script-backslash).
func (a *app) suggest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Suggestions", suggestBody(escapeQuotesAngles.Replace(r.URL.Query().Get("term"))))
}

func (a *app) safeSuggest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Suggestions", suggestBody(jsStringEscape.Replace(r.URL.Query().Get("term"))))
}
