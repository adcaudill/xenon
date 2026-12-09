package xenon

import (
	"html"
	"net/http"
	"regexp"
)

// The include scenarios simulate a front end parsing the application's
// response: SSI's set and echo of a variable (nginx's ssi), and ESI's
// remove (Varnish's do_esi). Every other directive, exec and include among
// them, is answered with the SSI error text or left as text: nothing runs
// or is fetched.
var (
	ssiSetEcho   = regexp.MustCompile(`<!--#set var="(\w{1,32})" value="(\w{1,64})" --><!--#echo var="(\w{1,32})" -->`)
	ssiDirective = regexp.MustCompile(`<!--#[^>]{0,200}-->`)
	esiRemoveTag = regexp.MustCompile(`(?s)<esi:remove>.{0,200}?</esi:remove>`)
)

func processSSI(s string) string {
	s = ssiSetEcho.ReplaceAllStringFunc(s, func(m string) string {
		g := ssiSetEcho.FindStringSubmatch(m)
		if g[1] != g[3] {
			return "(none)"
		}
		return g[2]
	})
	return ssiDirective.ReplaceAllString(s, "[an error occurred while processing the directive]")
}

func announceBody(msg string) string {
	return backLink + `<h1>Announcements</h1>
<form method="get"><input type="text" name="msg" placeholder="Preview a message" /><button>Preview</button></form>
<div class="alert-info">` + msg + `</div>`
}

// announce reflects msg into a page nginx parses for SSI (scenario
// ssi-injection).
func (a *app) announce(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Announcements", processSSI(announceBody(r.URL.Query().Get("msg"))))
}

func (a *app) safeAnnounce(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Announcements", processSSI(announceBody(html.EscapeString(r.URL.Query().Get("msg")))))
}

func offerBody(code string) string {
	return backLink + `<h1>Offers</h1>
<form method="get"><input type="text" name="code" placeholder="Offer code" /><button>Apply</button></form>
<p>Code ` + code + ` applied.</p>`
}

// offers reflects code into a page Varnish parses for ESI (scenario
// esi-injection).
func (a *app) offers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Offers", esiRemoveTag.ReplaceAllString(offerBody(r.URL.Query().Get("code")), ""))
}

func (a *app) safeOffers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	render(w, http.StatusOK, "Xenon Offers", esiRemoveTag.ReplaceAllString(offerBody(html.EscapeString(r.URL.Query().Get("code"))), ""))
}
