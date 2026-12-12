package xenon

import (
	"html"
	"net/http"
	"sync"
)

// Second-order SQL injection: a display name stored safely, then put in
// SQL by another page.

// penpals holds the pen-pal profiles' display names (the vulnerable one and
// the safe twin's).
type penpals struct {
	mu         sync.Mutex
	name, safe string
}

func (p *penpals) get(safe bool) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case safe && p.safe != "":
		return p.safe
	case !safe && p.name != "":
		return p.name
	}
	return "Sam Example"
}

func (p *penpals) set(safe bool, v string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if safe {
		p.safe = v
	} else {
		p.name = v
	}
}

// penpalProfile edits the pen-pal display name, stored with parameters
// (scenario sqli-second-order-penpal; its twin, sqli-second-order-safe).
func (a *app) penpalProfile(safe bool) http.HandlerFunc {
	base := "/penpal/"
	if safe {
		base = "/safe/penpal/"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			a.penpal.set(safe, r.PostFormValue("display_name"))
			http.Redirect(w, r, base+"profile", http.StatusSeeOther)
			return
		}
		render(w, http.StatusOK, "Xenon Pen Pals", backLink+`<h1>Your pen-pal profile</h1>
<form method="post" action="`+base+`profile"><label>Display name <input name="display_name" value="`+
			html.EscapeString(a.penpal.get(safe))+`" /></label><input type="submit" value="Save" /></form>
<p><a href="`+base+`letters">Your letters</a></p>`)
	}
}

// penpalLetters lists the letters for the display name, which it puts in
// ... WHERE recipient = '<name>' (scenario sqli-second-order-penpal): a
// quote the name holds breaks it, MySQL's error quoting what follows. The
// safe twin uses a parameter.
func (a *app) penpalLetters(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		name := a.penpal.get(safe)
		if !safe {
			if rest, broken := unpairedQuote(name); broken {
				render(w, http.StatusInternalServerError, "Xenon Pen Pals", backLink+alertError("MySQL Error 1064:",
					"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version "+
						"for the right syntax to use near '"+mysqlNear(rest)+"' ORDER BY sent DESC' at line 1"))
				return
			}
		}
		render(w, http.StatusOK, "Xenon Pen Pals", backLink+"<h1>Letters for "+html.EscapeString(name)+"</h1><p>2 letters.</p>")
	}
}

// unpairedQuote reports where a value in a single-quoted SQL string ends it
// (a quote not doubled), and what follows.
func unpairedQuote(v string) (string, bool) {
	for i := 0; i < len(v); i++ {
		if v[i] != '\'' {
			continue
		}
		if i+1 < len(v) && v[i+1] == '\'' {
			i++
			continue
		}
		return v[i+1:], true
	}
	return "", false
}
