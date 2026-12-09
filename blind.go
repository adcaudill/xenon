package xenon

import (
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Blind injection scenarios: database and shell errors are swallowed, so the
// only signals are differences in content (boolean) or timing.

var people = map[string]string{
	"alice": "Alice Anderson",
	"bob":   "Bob Brown",
}

var (
	quotedExpr = regexp.MustCompile(`(?is)^'([^']*)'(?:\s+(and|or)\s+(.+))?$`)
	andSplit   = regexp.MustCompile(`(?i)\s+and\s+`)
	sleepExpr  = regexp.MustCompile(`(?i)^sleep\s*\(\s*(\d+(?:\.\d+)?)\s*\)$`)
	// Not after a dot: x.sleep(1) is a function in schema x, not SLEEP.
	sleepAny = regexp.MustCompile(`(?i)(?:^|[^.\w])sleep\s*\(\s*(\d+(?:\.\d+)?)\s*\)`)
	cmpExpr  = regexp.MustCompile(`^('?)(\w+)'?\s*=\s*('?)(\w+)'?$`)
)

// stripSQLComment removes a trailing "-- " or "#" comment that is not inside
// a quoted string, as MySQL would.
func stripSQLComment(e string) string {
	inQuote := false
	for i := 0; i < len(e); i++ {
		switch c := e[i]; {
		case c == '\'':
			inQuote = !inQuote
		case inQuote:
		case c == '#':
			return e[:i]
		case c == '-' && strings.HasPrefix(e[i:], "--") && (i+2 == len(e) || e[i+2] == ' ' || e[i+2] == '\t'):
			return e[:i]
		}
	}
	return e
}

// balanced reports whether quotes and parentheses in e are balanced.
func balanced(e string) bool {
	quotes, depth := 0, 0
	for _, c := range e {
		switch c {
		case '\'':
			quotes++
		case '(':
			if quotes%2 == 0 {
				depth++
			}
		case ')':
			if quotes%2 == 0 {
				depth--
			}
		}
		if depth < 0 {
			return false
		}
	}
	return quotes%2 == 0 && depth == 0
}

// outsideQuotes blanks out the contents of single-quoted string literals.
func outsideQuotes(e string) string {
	var b strings.Builder
	in := false
	for _, c := range e {
		if c == '\'' {
			in = !in
			b.WriteRune(c)
			continue
		}
		if in {
			b.WriteByte(' ')
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// evalCond evaluates "a=b" or "SLEEP(n)" conditions. ok is false on a
// syntax error.
func evalCond(c string) (val bool, sleep time.Duration, ok bool) {
	c = strings.TrimSpace(c)
	if m := sleepExpr.FindStringSubmatch(c); m != nil {
		secs, _ := strconv.ParseFloat(m[1], 64)
		return false, time.Duration(secs * float64(time.Second)), true // SLEEP() returns 0
	}
	if m := cmpExpr.FindStringSubmatch(c); m != nil && strings.Count(c, "'")%2 == 0 {
		return m[2] == m[4], 0, true
	}
	return false, 0, false
}

// userQuery simulates: SELECT name FROM people WHERE username = '<v>'
// It returns the matched username ("" for none) and any SLEEP delay.
func userQuery(v string) (string, time.Duration) {
	e := stripSQLComment("'" + v + "'")
	if !balanced(e) {
		return "", 0 // syntax error, swallowed
	}
	m := quotedExpr.FindStringSubmatch(strings.TrimSpace(e))
	if m == nil {
		return "", 0
	}
	lit := m[1]
	_, match := people[lit]
	if m[2] == "" {
		if match {
			return lit, 0
		}
		return "", 0
	}

	conds, delay, all := andSplit.Split(m[3], -1), time.Duration(0), true
	for _, c := range conds {
		val, d, ok := evalCond(c)
		if !ok {
			return "", 0
		}
		delay += d
		all = all && val
	}
	if strings.EqualFold(m[2], "and") {
		// Conditions are only evaluated for rows matching the username.
		if !match {
			return "", 0
		}
		if all {
			return lit, delay
		}
		return "", delay
	}
	// OR: evaluated for every row; a true condition matches the first row.
	if all {
		return "alice", delay
	}
	if match {
		return lit, delay
	}
	return "", delay
}

func (a *app) renderUser(w http.ResponseWriter, safe bool, username string) {
	title := "User Directory"
	if safe {
		title += " (safe)"
	}
	body := backLink + "<h1>" + title + "</h1>"
	if name, ok := people[username]; ok {
		body += `<div class="profile"><h2>` + html.EscapeString(name) + `</h2><p>Username: ` +
			html.EscapeString(username) + `</p><p>Status: Active</p></div>`
	} else {
		body += alertInfo("Not found:", "No such user.")
	}
	render(w, http.StatusOK, "Xenon Users", body)
}

// user is blind boolean/time-based SQL injection in a string context
// (scenario sqli-blind-user). Errors render the same "No such user" page.
func (a *app) user(w http.ResponseWriter, r *http.Request) {
	username, delay := userQuery(r.URL.Query().Get("name"))
	a.sleep(r.Context(), delay)
	a.renderUser(w, false, username)
}

// safeUser looks the name up literally (scenario sqli-blind-user-safe).
func (a *app) safeUser(w http.ResponseWriter, r *http.Request) {
	a.renderUser(w, true, r.URL.Query().Get("name"))
}

// pixel is a 1x1 transparent GIF.
var pixel = []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")

func writePixel(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "image/gif")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(pixel)
}

// track simulates: INSERT INTO visits (ref) VALUES ('<ref>'). The response
// never varies, so only time-based techniques work (scenario sqli-time-track).
func (a *app) track(w http.ResponseWriter, r *http.Request) {
	e := stripSQLComment("('" + r.URL.Query().Get("ref") + "')")
	if balanced(e) {
		// Only SQL outside string literals executes.
		if m := sleepAny.FindStringSubmatch(outsideQuotes(e)); m != nil {
			secs, _ := strconv.ParseFloat(m[1], 64)
			a.sleep(r.Context(), time.Duration(secs*float64(time.Second)))
		}
	}
	writePixel(w)
}

// safeTrack records nothing and never delays (scenario sqli-time-track-safe).
func (a *app) safeTrack(w http.ResponseWriter, _ *http.Request) {
	writePixel(w)
}

func lookupBody(safe bool, msg string) string {
	title, action := "DNS Lookup", "/lookup"
	if safe {
		title, action = "DNS Lookup (safe)", "/safe/lookup"
	}
	return backLink + "<h1>" + title + `</h1>
<div class="desc">Lookups are processed in the background; results are emailed to the administrator.</div>
<form method="get" action="` + action + `">
  <input type="text" name="host" placeholder="example.com" />
  <button type="submit">Look up</button>
</form>` + msg
}

// lookup simulates: sh -c "nslookup <host> >/dev/null 2>&1" with output
// discarded (scenario cmdi-blind-lookup). Only sleep has a visible effect.
func (a *app) lookup(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	msg := ""
	if host != "" {
		_ = a.simulatePing(r, host)
		msg = alertInfo("Queued:", "Lookup scheduled for "+html.EscapeString(host)+".")
	}
	render(w, http.StatusOK, "Xenon Lookup", lookupBody(false, msg))
}

// safeLookup validates the host and runs nothing (scenario cmdi-blind-lookup-safe).
func (a *app) safeLookup(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	msg := ""
	switch {
	case host == "":
	case isDomain(host) || isIPv4(host):
		msg = alertInfo("Queued:", "Lookup scheduled for "+html.EscapeString(host)+".")
	default:
		msg = alertError("Error:", "Invalid host name.")
	}
	render(w, http.StatusOK, "Xenon Lookup", lookupBody(true, msg))
}
