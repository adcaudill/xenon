package xenon

import (
	"html"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// Secrets in URLs, and CORS allow-lists with gaps. Nothing here is
// exploitable: the session IDs belong to no one, the sign-in form accepts
// no password, the API key opens nothing, and the CORS endpoints return a
// fixed guest profile.

// store links to its items with the session ID in the URL, as servlet
// containers do for a client whose cookies they haven't seen yet
// (scenario session-in-url); the safe twin keeps it in the cookie.
func (a *app) store(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		id := strings.ToUpper(sessionToken())
		w.Header().Set("Cache-Control", "no-store")
		http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: id, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		base, suffix, title := "/store/item", ";jsessionid="+id, "Store"
		if safe {
			base, suffix, title = "/safe/store/item", "", "Store (safe)"
		}
		render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1><ul>
<li><a href="`+base+suffix+`?id=1">Blue Widget</a></li>
<li><a href="`+base+suffix+`?id=2">Red Widget</a></li>
</ul>`)
	}
}

func (a *app) storeItem(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Store Item", backLink+`<h1>Widget</h1><p>In stock.</p>`)
}

// quickLogin is a sign-in form submitted with GET, which puts the
// password in the URL (scenario password-get-form); the safe twin posts
// it. It accepts no password.
func (a *app) quickLogin(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		method, action := "get", "/quick-login"
		if safe {
			method, action = "post", "/safe/quick-login"
		}
		msg := ""
		if r.URL.Query().Get("username") != "" || r.FormValue("username") != "" {
			msg = alertError("Login Failed:", "Invalid username or password.")
		}
		render(w, http.StatusOK, "Quick Sign-in", backLink+`<h1>Quick Sign-in</h1>
<form method="`+method+`" action="`+action+`">
  <label for="username">Username:</label> <input type="text" id="username" name="username">
  <label for="password">Password:</label> <input type="password" id="password" name="password">
  <button type="submit">Sign in</button>
</form>`+msg)
	}
}

// mapsKey is the API key the maps page puts in its tile links.
const mapsKey = "Q9vR2mT7xL4pW8nK3sD6fH1j"

// maps links to its tiles with an API key in the URL (scenario
// api-key-in-url); the safe twin's tiles need none.
func (a *app) maps(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		link, title := "/maps/tile?api_key="+mapsKey+"&amp;z=3", "Store Locator"
		if safe {
			link, title = "/safe/maps/tile?z=3", "Store Locator (safe)"
		}
		render(w, http.StatusOK, title, backLink+`<h1>`+html.EscapeString(title)+`</h1><p><a href="`+link+`">Map of our stores</a></p>`)
	}
}

func (a *app) mapTile(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Map", backLink+`<h1>Map</h1><p>Three stores near you.</p>`)
}

// corsGuest answers with a fixed guest profile, allowing origin with
// credentials when allow says so.
func corsGuest(allow func(origin *url.URL, host string) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if o := r.Header.Get("Origin"); o != "" {
			if u, err := url.Parse(o); err == nil && allow(u, host) {
				w.Header().Set("Access-Control-Allow-Origin", o)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
		}
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"user":"guest","plan":"free"}`))
	}
}

var (
	// corsPrefix checks the origin with strings.HasPrefix, so
	// https://<host>.attacker.example passes (scenario cors-prefix-match).
	corsPrefix = corsGuest(func(o *url.URL, host string) bool {
		return strings.HasPrefix(o.String(), "https://"+host)
	})
	// corsExact compares the origin's scheme and host with the site's.
	corsExact = corsGuest(func(o *url.URL, host string) bool {
		return o.Scheme == "https" && o.Hostname() == host
	})
	// corsAnyScheme compares only the origin's host, so the site over
	// http:// is trusted too (scenario cors-http-origin).
	corsAnyScheme = corsGuest(func(o *url.URL, host string) bool {
		return o.Hostname() == host
	})
)
