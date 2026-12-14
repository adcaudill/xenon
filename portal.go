package xenon

import (
	"fmt"
	"html"
	"net/http"
	"sync"
)

// The portal is a second signed-in area whose session handling has two
// classic flaws (scenarios session-fixation and session-logout): signing in
// keeps the session ID the visitor already had, and signing out only clears
// the cookie in the browser. Its safe twin issues a new ID at sign-in and
// ends the session on the server at sign-out. It is not linked from any
// page, and its paths are not in common wordlists: the anonymous scans
// never reach it, and the session tests sign in with --login-url.

// portalSessions maps session IDs to the signed-in user ("" while anonymous).
type portalSessions struct {
	mu    sync.Mutex
	users map[string]string
}

func (p *portalSessions) get(id string) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, ok := p.users[id]
	return u, ok
}

func (p *portalSessions) set(id, user string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.users[id] = user
}

func (p *portalSessions) end(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.users, id)
}

const portalCookie = "portal_sid"

func portalBase(safe bool) string {
	if safe {
		return "/safe/xenon-portal/"
	}
	return "/xenon-portal/"
}

func (a *app) portalCookie(w http.ResponseWriter, base, id string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: portalCookie, Value: id, Path: base, MaxAge: maxAge, HttpOnly: true, //nolint:gosec // plain HTTP in tests
		SameSite: http.SameSiteLaxMode})
}

// portalSession returns the visitor's session ID, if the server knows it.
func (a *app) portalSession(r *http.Request) (id, user string, ok bool) {
	c, err := r.Cookie(portalCookie)
	if err != nil {
		return "", "", false
	}
	user, ok = a.portal.get(c.Value)
	return c.Value, user, ok
}

const portalLoginTmpl = `<h1>Portal sign-in%s</h1>
<form method="post" action="%slogin" class="stacked">
  <label for="username">Username:</label>
  <input type="text" id="username" name="username">
  <label for="password">Password:</label>
  <input type="password" id="password" name="password">
  <button type="submit">Sign in</button>
</form>`

// portalLoginForm starts an anonymous session, as many frameworks do on the
// first visit, so there is a session ID before signing in.
func (a *app) portalLoginForm(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		base := portalBase(safe)
		if _, _, ok := a.portalSession(r); !ok {
			id := sessionToken()
			a.portal.set(id, "")
			a.portalCookie(w, base, id, 0)
		}
		suffix := ""
		if safe {
			suffix = " (safe)"
		}
		render(w, http.StatusOK, "Portal", fmt.Sprintf(portalLoginTmpl, suffix, base))
	}
}

// portalLoginPost signs the visitor in. The vulnerable version marks the
// session ID they already had as signed in (session fixation); the safe one
// ends it and issues a new one.
func (a *app) portalLoginPost(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		base := portalBase(safe)
		user, pass := r.PostFormValue("username"), r.PostFormValue("password")
		if want, known := accounts[user]; !known || pass != want {
			render(w, http.StatusUnauthorized, "Portal", fmt.Sprintf(portalLoginTmpl, "", base)+
				alertError("Sign-in failed:", "Invalid username or password."))
			return
		}
		id, _, ok := a.portalSession(r)
		if safe || !ok {
			if ok {
				a.portal.end(id)
			}
			id = sessionToken()
			a.portalCookie(w, base, id, 0)
		}
		a.portal.set(id, user)
		http.Redirect(w, r, base, http.StatusFound)
	}
}

func (a *app) portalHome(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		base := portalBase(safe)
		_, user, ok := a.portalSession(r)
		if !ok || user == "" {
			http.Redirect(w, r, base+"login", http.StatusFound)
			return
		}
		signOut := `<p><a href="` + base + `logout">Sign out</a></p>`
		if safe {
			signOut = `<form method="post" action="` + base + `logout"><button type="submit">Sign out</button></form>`
		}
		// Both keep an API token in localStorage, as single-page apps do;
		// only the safe sign-out clears it (scenario session-storage-kept).
		tok := signJWT(`{"alg":"HS256","typ":"JWT"}`, fmt.Sprintf(`{"sub":%q,"jti":%q}`, user, sessionToken()), portalTokenKey)
		store := `<script>localStorage.setItem("portal_api_token", "` + tok + `")</script>`
		render(w, http.StatusOK, "Portal", "<h1>Portal</h1><p>Signed in as "+html.EscapeString(user)+".</p>"+signOut+store)
	}
}

// portalTokenKey signs the portal's API tokens (made up).
const portalTokenKey = "xenon-portal-token-key" //nolint:gosec // made up, for a test target

// portalLogout clears the cookie. The vulnerable version leaves the session
// valid on the server, so a copy of the ID still works (scenario
// session-logout), and the API token in the browser's storage (scenario
// session-storage-kept); the safe one ends the session and has the browser
// clear its storage (Clear-Site-Data).
func (a *app) portalLogout(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		base := portalBase(safe)
		if id, _, ok := a.portalSession(r); ok && safe {
			a.portal.end(id)
		}
		if safe {
			w.Header().Set("Clear-Site-Data", `"cookies", "storage"`)
		}
		a.portalCookie(w, base, "", -1)
		http.Redirect(w, r, base+"login", http.StatusFound)
	}
}

func (a *app) portalRoutes(mux *http.ServeMux) {
	for _, safe := range []bool{false, true} {
		base := portalBase(safe)
		mux.HandleFunc("GET "+base+"{$}", a.portalHome(safe))
		mux.HandleFunc("GET "+base+"login", a.portalLoginForm(safe))
		mux.HandleFunc("POST "+base+"login", a.portalLoginPost(safe))
		if safe {
			mux.HandleFunc("POST "+base+"logout", a.portalLogout(safe))
		} else {
			mux.HandleFunc("GET "+base+"logout", a.portalLogout(safe))
		}
	}
}
