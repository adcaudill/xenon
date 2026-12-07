package xenon

import (
	"html"
	"math"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Regular expression denial of service, simulated. Go's regexp (RE2) runs
// in linear time, so the time a backtracking engine would take is computed
// from the input and slept, capped at MaxSleep: nothing here uses CPU, so
// none of it can slow xenon down.

// usernameRun is a run of the characters a backtracking username pattern
// repeats over, ended by one it can't match.
var usernameRun = regexp.MustCompile(`([A-Za-z0-9]+)[^A-Za-z0-9._-]$`)

// usernameCheck says whether a username is available. It checks it with
// ^([a-zA-Z0-9]+[._-]?)*$, which backtracks over a long run of letters
// followed by a character it can't match, twice as long for each letter
// past 18 (scenario redos-username); the safe twin's pattern,
// ^[a-zA-Z0-9]+(?:[._-][a-zA-Z0-9]+)*$, doesn't.
func (a *app) usernameCheck(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("username")
		if m := usernameRun.FindStringSubmatch(u); m != nil && !safe && len(m[1]) > 18 {
			a.sleep(r.Context(), time.Duration(math.Pow(2, float64(len(m[1])-18)))*time.Millisecond)
		}
		action, title := "/username-check", "Username Check"
		if safe {
			action, title = "/safe/username-check", "Username Check (safe)"
		}
		msg := ""
		if u != "" {
			msg = "<p>" + html.EscapeString(u) + " is taken.</p>"
		}
		render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1>
<form method="get" action="`+action+`"><label for="username">Username:</label>
<input type="text" id="username" name="username" value="alice"><button type="submit">Check</button></form>`+msg)
	}
}

// pressReleases has an ETag, and compares If-None-Match with it after
// splitting the header on /\s*,\s*/, which takes quadratic time over a run
// of spaces between two other characters (scenario redos-if-none-match,
// as Rails before 7.0.4.1 on Ruby before 3.2); the safe twin splits on
// commas.
func (a *app) pressReleases(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		const etag = `"press-v1"`
		w.Header().Set("ETag", etag)
		inm := r.Header.Get("If-None-Match")
		if !safe && strings.Contains(inm, ",") {
			longest, run := 0, 0
			for _, c := range inm {
				if c == ' ' || c == '\t' {
					run++
					longest = max(longest, run)
				} else {
					run = 0
				}
			}
			if longest > 1000 {
				a.sleep(r.Context(), time.Duration(math.Pow(float64(longest)/1000, 2)*float64(time.Millisecond)))
			}
		}
		for _, t := range strings.Split(inm, ",") {
			if strings.TrimSpace(t) == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
		title := "Press Releases"
		if safe {
			title = "Press Releases (safe)"
		}
		render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1><p>No releases this quarter.</p>`)
	}
}
