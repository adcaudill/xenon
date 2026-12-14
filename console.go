package xenon

import (
	"fmt"
	"html"
	"net/http"
	"sync"
)

// The admin console signs in with a form whose token is bound to a cookie
// the page sets. The vulnerable one still has its default account,
// admin/admin (scenario default-credentials); the safe one's admin has a
// password of its own (made up), and refuses admin/admin.
func consolePassword(safe bool) string {
	if safe {
		return "Xen0n-Console-Own-Pass-7" // made up, for a test target
	}
	return "admin"
}

func consoleBase(safe bool) string {
	if safe {
		return "/safe/console/"
	}
	return "/console/"
}

func (a *app) consoleRoutes(mux *http.ServeMux) {
	for _, safe := range []bool{false, true} {
		base := consoleBase(safe)
		var mu sync.Mutex
		sessions := map[string]bool{}
		signedIn := func(r *http.Request) (string, bool) {
			c, err := r.Cookie("console_sid")
			if err != nil {
				return "", false
			}
			mu.Lock()
			defer mu.Unlock()
			return c.Value, sessions[c.Value]
		}
		form := func(w http.ResponseWriter, r *http.Request, msg string) {
			tok := sessionToken()
			w.Header().Set("Cache-Control", "no-store")
			http.SetCookie(w, &http.Cookie{Name: "console_csrf", Value: tok, Path: base, HttpOnly: true, Secure: r.TLS != nil, //nolint:gosec // Secure when served over TLS; xenon also serves plain HTTP
				SameSite: http.SameSiteLaxMode})
			body := `<h1>Admin Console</h1>`
			if msg != "" {
				body += alertError("Sign-in failed:", msg)
			}
			body += fmt.Sprintf(`<form method="post" action="%slogin">
<input type="hidden" name="csrf" value="%s" />
<label>Username <input type="text" name="username" autocomplete="username" /></label>
<label>Password <input type="password" name="password" autocomplete="current-password" /></label>
<input type="submit" value="Sign in" /></form>`, base, tok)
			render(w, http.StatusOK, "Admin Console", body)
		}
		mux.HandleFunc("GET "+base+"login", func(w http.ResponseWriter, r *http.Request) { form(w, r, "") })
		mux.HandleFunc("POST "+base+"login", func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie("console_csrf")
			if err != nil || c.Value != r.PostFormValue("csrf") {
				http.Error(w, "invalid form token", http.StatusForbidden)
				return
			}
			if r.PostFormValue("username") != "admin" || r.PostFormValue("password") != consolePassword(safe) {
				form(w, r, "Invalid username or password.")
				return
			}
			sid := sessionToken()
			mu.Lock()
			sessions[sid] = true
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "console_sid", Value: sid, Path: base, HttpOnly: true, Secure: r.TLS != nil, //nolint:gosec // Secure when served over TLS; xenon also serves plain HTTP
				SameSite: http.SameSiteLaxMode})
			http.Redirect(w, r, base, http.StatusFound)
		})
		mux.HandleFunc("GET "+base+"{$}", func(w http.ResponseWriter, r *http.Request) {
			if _, ok := signedIn(r); !ok {
				http.Redirect(w, r, base+"login", http.StatusFound)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			render(w, http.StatusOK, "Admin Console", `<h1>Admin Console</h1><p>Signed in as `+html.EscapeString("admin")+
				`.</p><p><a href="`+base+`logout">Sign out</a></p>`)
		})
		mux.HandleFunc("GET "+base+"logout", func(w http.ResponseWriter, r *http.Request) {
			if sid, ok := signedIn(r); ok {
				mu.Lock()
				delete(sessions, sid)
				mu.Unlock()
			}
			http.SetCookie(w, &http.Cookie{Name: "console_sid", Value: "", Path: base, MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, //nolint:gosec // Secure when served over TLS; xenon also serves plain HTTP
				SameSite: http.SameSiteLaxMode})
			http.Redirect(w, r, base+"login", http.StatusFound)
		})
	}
}
