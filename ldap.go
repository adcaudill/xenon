package xenon

import (
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
)

// A staff directory searched with LDAP filters built by concatenation, as
// PHP's ldap_search pages do. There is no directory server: the filters
// are evaluated by a small RFC 4515 reader over an in-memory list of
// made-up people with no passwords or other secrets, so a filter can only
// find these entries.
//
//   - /directory/people?q=: a substring search of names and mail,
//     (&(objectClass=inetOrgPerson)(|(cn=*q*)(mail=*q*))); a filter that
//     doesn't parse is reported as PHP does ("ldap_search(): Search: Bad
//     search filter") (scenario ldap-search-error).
//   - /directory/profile?uid=: a profile by (uid=...); errors are hidden
//     (ldap-profile-blind): only what the filter finds shows.
//   - /directory/login: a sign-in form that searches (&(objectClass=person)
//     (uid=...)) and says whether it found the account (ldap-login-oracle);
//     no password is ever right.
//
// The safe twins, under /safe/directory/, escape values (RFC 4515).

type ldapEntry map[string][]string

var ldapPeople = func() []ldapEntry {
	var out []ldapEntry
	for _, p := range [][4]string{
		{"alice", "Alice Anderson", "Engineering", "Engineer"},
		{"bob", "Bob Brown", "Engineering", "Manager"},
		{"carol", "Carol Chen", "Sales", "Account Executive"},
		{"dave", "Dave Diaz", "Support", "Technician"},
	} {
		out = append(out, ldapEntry{
			"objectclass": {"top", "person", "inetOrgPerson"}, "uid": {p[0]}, "cn": {p[1]},
			"mail": {p[0] + "@xenon.example"}, "ou": {p[2]}, "title": {p[3]},
		})
	}
	return out
}()

var errBadFilter = errors.New("bad search filter")

// ldapFilter is a parsed filter.
type ldapFilter func(ldapEntry) bool

// parseLDAPFilter reads an RFC 4515 filter (&, |, !, equality, presence,
// and substrings; \XX escapes); anything else, including text after the
// filter, is a bad filter.
func parseLDAPFilter(s string) (ldapFilter, error) {
	f, rest, err := ldapParse(s)
	if err != nil || rest != "" {
		return nil, errBadFilter
	}
	return f, nil
}

func ldapParse(s string) (ldapFilter, string, error) {
	if len(s) < 3 || s[0] != '(' {
		return nil, "", errBadFilter
	}
	s = s[1:]
	switch s[0] {
	case '&', '|':
		op := s[0]
		s = s[1:]
		var subs []ldapFilter
		for len(s) > 0 && s[0] == '(' {
			f, rest, err := ldapParse(s)
			if err != nil {
				return nil, "", err
			}
			subs, s = append(subs, f), rest
		}
		if len(s) == 0 || s[0] != ')' || len(subs) == 0 {
			return nil, "", errBadFilter
		}
		return func(e ldapEntry) bool {
			for _, f := range subs {
				if f(e) == (op == '|') {
					return op == '|'
				}
			}
			return op == '&'
		}, s[1:], nil
	case '!':
		f, rest, err := ldapParse(s[1:])
		if err != nil || len(rest) == 0 || rest[0] != ')' {
			return nil, "", errBadFilter
		}
		return func(e ldapEntry) bool { return !f(e) }, rest[1:], nil
	}
	end := strings.IndexByte(s, ')')
	if end < 0 {
		return nil, "", errBadFilter
	}
	item, rest := s[:end], s[end+1:]
	attr, value, ok := strings.Cut(item, "=")
	if !ok || attr == "" || strings.ContainsAny(attr, "(*\\ ") || strings.ContainsRune(value, '(') {
		return nil, "", errBadFilter
	}
	attr = strings.ToLower(attr)
	if value == "*" {
		return func(e ldapEntry) bool { return len(e[attr]) > 0 }, rest, nil
	}
	parts := strings.Split(value, "*")
	for i, p := range parts {
		if p == "" && i > 0 && i < len(parts)-1 {
			return nil, "", errBadFilter // "**"
		}
		d, err := ldapUnescape(p)
		if err != nil {
			return nil, "", err
		}
		parts[i] = strings.ToLower(d)
	}
	return func(e ldapEntry) bool {
		for _, v := range e[attr] {
			if ldapMatch(strings.ToLower(v), parts) {
				return true
			}
		}
		return false
	}, rest, nil
}

// ldapUnescape decodes \XX escapes.
func ldapUnescape(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", errBadFilter
		}
		n, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return "", errBadFilter
		}
		b.WriteByte(byte(n))
		i += 2
	}
	return b.String(), nil
}

// ldapMatch matches v against a value split at its "*"s.
func ldapMatch(v string, parts []string) bool {
	if len(parts) == 1 {
		return v == parts[0]
	}
	if !strings.HasPrefix(v, parts[0]) {
		return false
	}
	v = v[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(v, p)
		if i < 0 {
			return false
		}
		v = v[i+len(p):]
	}
	return strings.HasSuffix(v, parts[len(parts)-1])
}

// ldapEscape escapes a value for a filter (RFC 4515).
func ldapEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\', '*', '(', ')', 0:
			fmt.Fprintf(&b, `\%02x`, c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// ldapSearch finds the entries a filter matches.
func ldapSearch(filter string) ([]ldapEntry, error) {
	f, err := parseLDAPFilter(filter)
	if err != nil {
		return nil, err
	}
	var out []ldapEntry
	for _, e := range ldapPeople {
		if f(e) {
			out = append(out, e)
		}
	}
	return out, nil
}

func ldapValue(v string, safe bool) string {
	if safe {
		return ldapEscape(v)
	}
	return v
}

func ldapTitle(title string, safe bool) string {
	if safe {
		return title + " (safe)"
	}
	return title
}

func (a *app) directoryPeople(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		v := ldapValue(q, safe)
		title := ldapTitle("People Search", safe)
		form := `<form method="get"><input type="text" name="q" value="` + html.EscapeString(q) + `" /> <input type="submit" value="Search" /></form>`
		found, err := ldapSearch("(&(objectClass=inetOrgPerson)(|(cn=*" + v + "*)(mail=*" + v + "*)))")
		if err != nil {
			render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1>`+form+
				`<p class="error"><b>Warning</b>: ldap_search(): Search: Bad search filter in <b>/var/www/html/directory/people.php</b> on line <b>14</b></p>`)
			return
		}
		var rows strings.Builder
		for _, e := range found {
			fmt.Fprintf(&rows, "<li>%s &lt;%s&gt;, %s</li>", html.EscapeString(e["cn"][0]), html.EscapeString(e["mail"][0]), html.EscapeString(e["title"][0]))
		}
		body := "<p>Nobody matches.</p>"
		if rows.Len() > 0 {
			body = "<ul>" + rows.String() + "</ul>"
		}
		render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1>`+form+body)
	}
}

func (a *app) directoryProfile(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		uid := r.URL.Query().Get("uid")
		title := ldapTitle("Profile", safe)
		found, err := ldapSearch("(uid=" + ldapValue(uid, safe) + ")")
		if err != nil || len(found) == 0 {
			render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1><p>No such person.</p>`)
			return
		}
		e := found[0]
		render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1><p>`+html.EscapeString(e["cn"][0])+`<br/>`+
			html.EscapeString(e["mail"][0])+`<br/>`+html.EscapeString(e["ou"][0])+`</p>`)
	}
}

func (a *app) directoryLogin(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		title := ldapTitle("Directory Sign-in", safe)
		msg := ""
		if r.Method == http.MethodPost {
			found, err := ldapSearch("(&(objectClass=person)(uid=" + ldapValue(r.PostFormValue("username"), safe) + "))")
			switch {
			case err != nil:
				msg = "Sign-in is unavailable right now."
			case len(found) == 0:
				msg = "There is no account with that username."
			default:
				msg = "The password is incorrect." // no password is ever right here
			}
		}
		render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1><p>`+msg+`</p><form method="post">
<input type="text" name="username" /> <input type="password" name="password" /> <input type="submit" value="Sign in" /></form>`)
	}
}
