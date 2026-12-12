package xenon

import (
	"fmt"
	"html"
	"net/http"
	"strings"
)

// A redirect that carries the page it guards, SQL in a form, and an
// account page that shows the password.

// backofficePage is the order list an anonymous visitor must not see.
func backofficePage() string {
	var b strings.Builder
	b.WriteString(backLink + `<h1>Back Office: Open Orders</h1><table><tr><th>Order</th><th>Customer</th><th>Ship to</th><th>Total</th></tr>`)
	customers := []string{"R. Alvarez", "M. Chen", "S. Okafor", "J. Lindqvist", "P. Novak", "A. Haddad", "K. Tanaka", "L. Moreau", "D. Fischer", "N. Rossi"}
	for i, c := range customers {
		fmt.Fprintf(&b, "<tr><td>%d</td><td>%s</td><td>%d Harbor Road, Unit %d, Port Example</td><td>$%d.50</td></tr>", 5100+i, c, 10+i*7, i+1, 40+i*13)
	}
	b.WriteString("</table><p>Orders ship within two business days. Refunds are approved by the duty manager.</p>")
	return b.String()
}

// backoffice checks for a session and redirects to /login without one, but
// goes on to render the page as the redirect's body (scenario
// redirect-backoffice); the safe twin stops at the redirect.
func (a *app) backoffice(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		signedIn := false
		if c, err := r.Cookie("session"); err == nil {
			_, signedIn = a.sessions.Load(c.Value)
		}
		if !signedIn {
			if safe {
				http.Redirect(w, r, "/login?next=/safe/backoffice/", http.StatusFound)
				return
			}
			w.Header().Set("Location", "/login?next=/backoffice/")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusFound)
			// No return: the page is rendered anyway (execution after redirect).
		}
		page := backofficePage()
		if signedIn {
			render(w, http.StatusOK, "Xenon Back Office", page)
			return
		}
		_, _ = fmt.Fprintf(w, "<!DOCTYPE html><html><head><title>Xenon Back Office</title></head><body>%s</body></html>", page)
	}
}

// analyticsReports are the reports the analytics form names, by their SQL
// (scenario sql-statement-analytics) or by name (its safe twin). The SQL is
// only looked up, never run.
var analyticsReports = map[string]struct{ name, sql, result string }{
	"region": {"Sales by region", "SELECT region, SUM(total) FROM orders GROUP BY region ORDER BY region", "North $12,410; South $9,870; West $15,002"},
	"month":  {"Orders by month", "SELECT month, COUNT(*) FROM orders GROUP BY month", "October 412; November 498; December 377"},
}

// analytics offers reports from a form whose options are SQL statements
// (scenario sql-statement-analytics); the safe twin's are report names.
func (a *app) analytics(safe bool) http.HandlerFunc {
	base := "/analytics/"
	if safe {
		base = "/safe/analytics/"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		b.WriteString(backLink + `<h1>Analytics</h1><form method="get" action="` + base + `run"><select name="`)
		if safe {
			b.WriteString(`report">`)
		} else {
			b.WriteString(`query">`)
		}
		for _, k := range []string{"region", "month"} {
			v := analyticsReports[k].sql
			if safe {
				v = k
			}
			fmt.Fprintf(&b, `<option value="%s">%s</option>`, html.EscapeString(v), analyticsReports[k].name)
		}
		b.WriteString(`</select><input type="submit" value="Run report" /></form>`)
		render(w, http.StatusOK, "Xenon Analytics", b.String())
	}
}

// analyticsRun shows the report its form named; anything else isn't found.
func (a *app) analyticsRun(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for k, rep := range analyticsReports {
			if (safe && r.URL.Query().Get("report") == k) || (!safe && r.URL.Query().Get("query") == rep.sql) {
				render(w, http.StatusOK, "Xenon Analytics", backLink+"<h1>"+rep.name+"</h1><p>"+rep.result+"</p>")
				return
			}
		}
		render(w, http.StatusOK, "Xenon Analytics", backLink+"<h1>Report not found</h1>")
	}
}

// memberAccount shows the signed-in member's account, with the password
// filled in (scenario password-returned-account); the safe twin leaves the
// field empty.
func (a *app) memberAccount(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := a.member(w, r)
		if user == "" {
			return
		}
		value := ""
		if !safe {
			value = accounts[user]
		}
		render(w, http.StatusOK, "Xenon Members", backLink+"<h1>Your account</h1><p>Username: "+html.EscapeString(user)+"</p>"+
			`<form method="post" action="/members/account/save"><label>Password <input type="password" name="password" value="`+
			html.EscapeString(value)+`" /></label><input type="submit" value="Save" /></form>`)
	}
}
