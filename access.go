package xenon

import (
	"html"
	"net"
	"net/http"
	"sort"
	"strings"
)

// Access control: one member's orders served to another, a members page
// that forgot its check, a rule that matches a path only as written, and a
// client address taken from a header.

// memberOrders are the members' orders, by id, and whose they are.
var memberOrders = map[string]string{"1001": "admin", "1002": "admin", "2001": "test@example.com", "3001": "admin@example.com"}

// ordersList links the signed-in member's own orders (scenarios
// idor-member-orders, idor-member-orders-safe).
func (a *app) ordersList(safe bool) http.HandlerFunc {
	base := "/members/orders/"
	if safe {
		base = "/safe/members/orders/"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		user := a.member(w, r)
		if user == "" {
			return
		}
		var ids []string
		for id, owner := range memberOrders {
			if owner == user {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		var b strings.Builder
		b.WriteString(backLink + "<h1>Your orders</h1><p>Signed in as " + html.EscapeString(user) + ".</p><ul class=\"links\">")
		for _, id := range ids {
			b.WriteString(`<li><a href="` + base + id + `">Order ` + id + `</a></li>`)
		}
		b.WriteString("</ul>")
		render(w, http.StatusOK, "Xenon Members", b.String())
	}
}

// memberOrder shows an order to any signed-in member (scenario
// idor-member-orders); the safe twin, only to its owner.
func (a *app) memberOrder(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := a.member(w, r)
		if user == "" {
			return
		}
		id := r.PathValue("id")
		owner, ok := memberOrders[id]
		if !ok || (safe && owner != user) {
			http.NotFound(w, r)
			return
		}
		render(w, http.StatusOK, "Xenon Members", backLink+"<h1>Order "+id+"</h1><p>Signed in as "+html.EscapeString(user)+
			".</p><p>3 items, shipped to the address on file, $"+id[:2]+".40.</p>")
	}
}

// membersExport is a members page that forgot to check the session
// (scenario anonymous-members-export): it's served to anyone.
func (a *app) membersExport(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Xenon Members", backLink+"<h1>Export</h1><p>Members: 3. Orders: 4. Last export: never.</p>")
}

// crew is refused by a rule that matches /crew as written, while the
// application serves /crew/ (scenario forbidden-bypass-crew); the safe
// twin refuses every form of its path.
func (a *app) crew(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := strings.ToLower(r.URL.EscapedPath())
		if safe || p == "/crew" {
			http.Error(w, "403 Forbidden: crew only", http.StatusForbidden)
			return
		}
		render(w, http.StatusOK, "Xenon Crew", backLink+"<h1>Crew room</h1><p>Rota, payroll contacts, and the "+
			"building's door codes are kept here.</p>")
	}
}

// whoami shows the client's address, taken from X-Forwarded-For when it's
// sent (scenario client-ip-spoofable); the safe twin shows the connection's.
func (a *app) whoami(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = r.RemoteAddr
		}
		if v := r.Header.Get("X-Forwarded-For"); !safe && v != "" {
			ip = strings.TrimSpace(strings.Split(v, ",")[0])
		}
		render(w, http.StatusOK, "Xenon", backLink+"<h1>Your connection</h1><p>Your address: "+html.EscapeString(ip)+"</p>")
	}
}
