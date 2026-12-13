package xenon

import (
	"encoding/base64"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// The blind scenarios simulate input that reaches an evaluator whose result
// never shows (a background job, an email): the only sign is a lookup of
// the host a payload names, which xenon reports through Options.Lookup
// rather than making. They act on the payload shapes a scanner sends, and
// evaluate nothing. The remote file inclusion scenario simulates PHP's
// include of a data: URL, for the payload shape alone.

var (
	// PHP's gethostbyname, joined into a single-quoted string literal,
	// alone ('.gethostbyname('host').') or in an arrow function, which
	// only PHP parses ('.(fn()=>gethostbyname('host'))().'); not inside
	// Perl's scalar().
	phpLookup = regexp.MustCompile(`'\.(?:\(fn\(\)=>)?gethostbyname\('([a-z0-9.-]{1,200})'\)(?:\)\(\))?\.'`)
	// Jinja2's way to Python's socket.gethostbyname from a template.
	jinjaLookup = regexp.MustCompile(`\{\{(?:lipsum|self\.__init__)\.__globals__\.__builtins__\.__import__\('socket'\)\.gethostbyname\('([a-z0-9.-]{1,200})'\)\}\}`)
	// The PHP a data: URL carries: echo strrev('...');
	phpEchoStrrev = regexp.MustCompile(`^<\?php echo strrev\('([A-Za-z0-9]{1,64})'\); \?>`)
)

func (a *app) reportLookup(host string) {
	if a.opts.Lookup != nil {
		a.opts.Lookup(host)
	}
}

func queued(w http.ResponseWriter, title, what string) {
	render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1><p>`+what+`</p>`)
}

// jobsGreeting simulates a background job that runs
// eval("return 'Hello, " . $name . "';") and shows nothing of it (scenario
// code-injection-php-blind-oob).
func (a *app) jobsGreeting(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if m := phpLookup.FindStringSubmatch(name); m != nil && !strings.Contains(name, "scalar(gethostbyname") {
		a.reportLookup(m[1])
	}
	queued(w, "Greeting card queued", "We'll send your card to "+html.EscapeString(name)+" shortly.")
}

// safeJobsGreeting builds the greeting with string concatenation.
func (a *app) safeJobsGreeting(w http.ResponseWriter, r *http.Request) {
	queued(w, "Greeting card queued", "We'll send your card to "+html.EscapeString(r.URL.Query().Get("name"))+" shortly.")
}

// mailWelcome simulates a welcome email whose Jinja2 template is built
// from the name and rendered where the page never shows it (scenario
// ssti-jinja-blind-oob).
func (a *app) mailWelcome(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if m := jinjaLookup.FindStringSubmatch(name); m != nil {
		a.reportLookup(m[1])
	}
	queued(w, "Welcome email sent", "Check your inbox, "+html.EscapeString(name)+".")
}

// safeMailWelcome passes the name to the template as a variable.
func (a *app) safeMailWelcome(w http.ResponseWriter, r *http.Request) {
	queued(w, "Welcome email sent", "Check your inbox, "+html.EscapeString(r.URL.Query().Get("name"))+".")
}

// dataURL returns what PHP reads from a data: URL (plain or base64).
func dataURL(v string) (string, bool) {
	switch {
	case strings.HasPrefix(v, "data://text/plain;base64,"):
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, "data://text/plain;base64,"))
		return string(b), err == nil
	case strings.HasPrefix(v, "data://text/plain,"):
		s, err := url.PathUnescape(strings.TrimPrefix(v, "data://text/plain,"))
		return s, err == nil
	}
	return "", false
}

var pages = map[string]string{"home": "Welcome to the Xenon pages.", "about": "Xenon is a test target."}

func pageBody(action, body string) string {
	return backLink + `<h1>Pages</h1><nav><a href="` + action + `?page=home">Home</a> <a href="` + action + `?page=about">About</a></nav><main>` + body + `</main>`
}

// pagesView simulates include($_GET['page']) with allow_url_include on
// (scenario rfi-pages): a data: URL's echo strrev('...') is shown run.
func (a *app) pagesView(w http.ResponseWriter, r *http.Request) {
	page := r.URL.Query().Get("page")
	if c, ok := dataURL(page); ok {
		if m := phpEchoStrrev.FindStringSubmatch(c); m != nil {
			render(w, http.StatusOK, "Xenon Pages", pageBody("/pages/view", html.EscapeString(reverseString(m[1]))))
			return
		}
	}
	if body, ok := pages[page]; ok {
		render(w, http.StatusOK, "Xenon Pages", pageBody("/pages/view", body))
		return
	}
	render(w, http.StatusOK, "Xenon Pages", pageBody("/pages/view", "<b>Warning</b>: include("+html.EscapeString(page)+"): Failed to open stream"))
}

// safePagesView maps the name to one of its pages.
func (a *app) safePagesView(w http.ResponseWriter, r *http.Request) {
	body, ok := pages[r.URL.Query().Get("page")]
	if !ok {
		body = "No such page."
	}
	render(w, http.StatusOK, "Xenon Pages", pageBody("/safe/pages/view", body))
}
