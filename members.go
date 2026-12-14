package xenon

import (
	"html"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
)

// The members area is only reachable signed in (a session cookie from
// /login): scenarios here need an authenticated scan.

// member returns the signed-in user, or "" (after redirecting to /login).
func (a *app) member(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie("session"); err == nil {
		if user, ok := a.sessions.Load(c.Value); ok {
			if a.opts.SessionRequests > 0 {
				n, _ := a.sessionUses.LoadOrStore(c.Value, new(atomic.Int64))
				if n.(*atomic.Int64).Add(1) > int64(a.opts.SessionRequests) {
					a.sessions.Delete(c.Value) // expired
					http.Redirect(w, r, "/login", http.StatusFound)
					return ""
				}
			}
			return user.(string)
		}
	}
	http.Redirect(w, r, "/login", http.StatusFound)
	return ""
}

func (a *app) members(w http.ResponseWriter, r *http.Request) {
	user := a.member(w, r)
	if user == "" {
		return
	}
	render(w, http.StatusOK, "Xenon Members", backLink+"<h1>Members</h1><p>Signed in as "+html.EscapeString(user)+".</p>"+
		`<ul class="links"><li><a href="/members/invoice?id=1">Invoice #1</a></li>`+
		`<li><a href="/safe/members/invoice?id=1">Invoice #1 (safe)</a></li>`+
		`<li><a href="/members/orders">Your orders</a></li><li><a href="/safe/members/orders">Your orders (safe)</a></li>`+
		`<li><a href="/members/export">Export</a></li>`+
		`<li><a href="/members/account">Your account</a></li><li><a href="/safe/members/account">Your account (safe)</a></li><li><a href="/members/site-admin/">Site administration</a></li>`+
		`<li><a href="/members/settings">Settings</a></li><li><a href="/safe/members/settings">Settings (safe)</a></li>`+
		`<li><a href="/logout">Sign out</a></li></ul>`)
}

// memberInvoice builds ... WHERE id = <id> AND owner = ... from the id
// (scenario members-sqli).
func (a *app) memberInvoice(w http.ResponseWriter, r *http.Request) {
	if a.member(w, r) == "" {
		return
	}
	id := r.URL.Query().Get("id")
	if _, err := strconv.Atoi(id); err != nil {
		i := max(strings.IndexAny(id, `'"`), 0)
		render(w, http.StatusOK, "Xenon Members", backLink+alertError("MySQL Error 1064:",
			"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version "+
				"for the right syntax to use near '"+mysqlNear(id[i:])+" AND owner = 1' at line 1"))
		return
	}
	render(w, http.StatusOK, "Xenon Members", backLink+"<h1>Invoice #"+id+"</h1><p>3 widgets, $29.97.</p>")
}

// safeMemberInvoice validates the id (scenario members-sqli-safe).
func (a *app) safeMemberInvoice(w http.ResponseWriter, r *http.Request) {
	if a.member(w, r) == "" {
		return
	}
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil {
		render(w, http.StatusBadRequest, "Xenon Members", backLink+alertError("Error:", "Invalid invoice number."))
		return
	}
	render(w, http.StatusOK, "Xenon Members", backLink+"<h1>Invoice #"+strconv.Itoa(id)+"</h1><p>3 widgets, $29.97.</p>")
}
