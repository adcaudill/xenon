package xenon

import (
	"html"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// The stored XSS scenarios keep what's posted, in memory (at most
// maxEntries per list, 512 bytes each), and show it later. Every page
// that shows it has a script-blocking CSP, as the reflected scenarios do:
// markup stored by anyone renders, but runs nothing.
const (
	maxEntries    = 300
	maxEntryBytes = 512
)

type entryList struct {
	mu    sync.Mutex
	items []string
}

func (l *entryList) add(v string) {
	if len(v) > maxEntryBytes {
		v = v[:maxEntryBytes]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.items = append(l.items, v)
	if len(l.items) > maxEntries {
		l.items = l.items[len(l.items)-maxEntries:]
	}
}

func (l *entryList) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.items...)
}

var (
	visitorBook, safeVisitorBook entryList
	nicknames, safeNicknames     entryList
	tickets, safeTickets         entryList
	ticketPreviews               = struct {
		sync.Mutex
		m map[string]string
	}{m: map[string]string{}}
	ideas entryList
)

func visitorsBody(action string, entries []string) string {
	b := backLink + `<h1>Visitor Book</h1>
<form method="post" action="` + action + `">
  <input type="text" name="name" placeholder="Your name" />
  <textarea name="note" placeholder="Leave a note"></textarea>
  <button type="submit">Sign</button>
</form><ul>`
	for i := len(entries) - 1; i >= 0; i-- {
		b += "<li>" + entries[i] + "</li>"
	}
	return b + "</ul>"
}

// visitors shows each note as posted (scenario xss-stored-visitors); the
// name is encoded.
func (a *app) visitors(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	if r.Method == http.MethodPost {
		visitorBook.add("<b>" + html.EscapeString(r.FormValue("name")) + "</b>: " + r.FormValue("note"))
		http.Redirect(w, r, "/visitors", http.StatusSeeOther)
		return
	}
	render(w, http.StatusOK, "Xenon Visitor Book", visitorsBody("/visitors", visitorBook.all()))
}

func (a *app) safeVisitors(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	if r.Method == http.MethodPost {
		safeVisitorBook.add("<b>" + html.EscapeString(r.FormValue("name")) + "</b>: " + html.EscapeString(r.FormValue("note")))
		http.Redirect(w, r, "/safe/visitors", http.StatusSeeOther)
		return
	}
	render(w, http.StatusOK, "Xenon Visitor Book", visitorsBody("/safe/visitors", safeVisitorBook.all()))
}

// nickname saves a nickname, shown on /team (scenario
// xss-stored-team-attribute).
func (a *app) nickname(w http.ResponseWriter, r *http.Request) {
	nicknameForm(w, r, "/nickname", "/team", &nicknames)
}

func (a *app) safeNickname(w http.ResponseWriter, r *http.Request) {
	nicknameForm(w, r, "/safe/nickname", "/safe/team", &safeNicknames)
}

func nicknameForm(w http.ResponseWriter, r *http.Request, action, team string, list *entryList) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	msg := ""
	if r.Method == http.MethodPost {
		list.add(r.FormValue("nickname"))
		msg = `<p>Saved. See the <a href="` + team + `">team page</a>.</p>`
	}
	render(w, http.StatusOK, "Xenon Nickname", backLink+`<h1>Your Nickname</h1>
<form method="post" action="`+action+`"><input type="text" name="nickname" /><button type="submit">Save</button></form>`+msg)
}

// team shows nicknames in a single-quoted attribute, encoding < > & and
// double quotes but not single ones (htmlspecialchars with ENT_COMPAT).
func (a *app) team(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	b := backLink + "<h1>Team</h1>"
	for _, n := range nicknames.all() {
		b += "<span class='member' title='" + strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(n) + "'>member</span> "
	}
	render(w, http.StatusOK, "Xenon Team", b)
}

func (a *app) safeTeam(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	b := backLink + "<h1>Team</h1>"
	for _, n := range safeNicknames.all() {
		b += "<span class='member' title='" + html.EscapeString(n) + "'>member</span> "
	}
	render(w, http.StatusOK, "Xenon Team", b)
}

// ticketsPage lists tickets; a new one is previewed, then created (scenario
// xss-stored-ticket-preview).
func ticketsPage(w http.ResponseWriter, base string, list *entryList, encode bool) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	b := backLink + `<h1>Support Tickets</h1>
<form method="post" action="` + base + `/preview"><input type="text" name="subject" /><button type="submit">Preview</button></form><ul>`
	for _, t := range list.all() {
		if encode {
			t = html.EscapeString(t)
		}
		b += "<li>" + t + "</li>"
	}
	render(w, http.StatusOK, "Xenon Tickets", b+"</ul>")
}

func (a *app) tickets(w http.ResponseWriter, _ *http.Request) {
	ticketsPage(w, "/tickets", &tickets, false)
}

func (a *app) safeTickets(w http.ResponseWriter, _ *http.Request) {
	ticketsPage(w, "/safe/tickets", &safeTickets, true)
}

func ticketPreview(base string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", noScriptCSP)
		subject := r.FormValue("subject")
		if len(subject) > maxEntryBytes {
			subject = subject[:maxEntryBytes]
		}
		ticketPreviews.Lock()
		if len(ticketPreviews.m) > 500 {
			ticketPreviews.m = map[string]string{}
		}
		id := strconv.Itoa(len(ticketPreviews.m) + 1)
		ticketPreviews.m[base+id] = subject
		ticketPreviews.Unlock()
		render(w, http.StatusOK, "Xenon Ticket Preview", backLink+`<h1>Preview</h1><p>`+html.EscapeString(subject)+`</p>
<form method="post" action="`+base+`/create"><input type="hidden" name="preview" value="`+id+`" /><button type="submit">Create Ticket</button></form>`)
	}
}

func ticketCreate(base string, list *entryList) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ticketPreviews.Lock()
		s, ok := ticketPreviews.m[base+r.FormValue("preview")]
		delete(ticketPreviews.m, base+r.FormValue("preview"))
		ticketPreviews.Unlock()
		if ok {
			list.add(s)
		}
		http.Redirect(w, r, base, http.StatusSeeOther)
	}
}

// ideasPage takes suggestions and shows none until approved: nothing is
// ever approved (scenario xss-stored-moderated, not vulnerable).
func (a *app) ideasPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", noScriptCSP)
	msg := ""
	if r.Method == http.MethodPost {
		ideas.add(r.FormValue("idea"))
		msg = "<p>Thanks: it will appear once approved.</p>"
	}
	render(w, http.StatusOK, "Xenon Ideas", backLink+`<h1>Ideas</h1>
<form method="post" action="/ideas"><textarea name="idea"></textarea><button type="submit">Suggest</button></form>`+msg+"<ul></ul>")
}
