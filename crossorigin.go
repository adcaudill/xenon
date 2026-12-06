package xenon

import (
	"encoding/base64"
	"net/http"
	"strings"
)

// Scenarios for passive checks of headers and cookies: invalid
// cross-origin isolation headers, a cookie set twice in one response, a
// password kept in a cookie, and a page whose URL (with a token in its
// query string) is sent to another site in the Referer header.

// isolation sends COOP and CORP values browsers don't recognize ("same-site"
// is a CORP value, not a COOP one; "same-host" is no value at all), so the
// browser ignores them (scenario cross-origin-invalid).
func isolation(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if safe {
			w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
			w.Header().Set("Cross-Origin-Embedder-Policy", "require-corp")
			w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		} else {
			w.Header().Set("Cross-Origin-Opener-Policy", "same-site")
			w.Header().Set("Cross-Origin-Embedder-Policy", "require-corp")
			w.Header().Set("Cross-Origin-Resource-Policy", "same-host")
		}
		render(w, http.StatusOK, "Embedded Reports", backLink+"<h1>Embedded Reports</h1><p>Reports shown in other windows.</p>")
	}
}

// preferences sets the theme cookie twice in one response (scenario
// cookie-duplicate); the safe twin sets it once.
func preferences(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		name := "theme"
		if safe {
			name = "theme_safe"
		}
		w.Header().Set("Cache-Control", "no-store")
		set := func(v string) {
			http.SetCookie(w, &http.Cookie{Name: name, Value: v, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		}
		set("light")
		if !safe {
			set("dark")
		}
		render(w, http.StatusOK, "Preferences", backLink+"<h1>Preferences</h1><p>Theme saved.</p>")
	}
}

// fakeRememberPassword is a (fake) password, assembled at runtime.
var fakeRememberPassword = strings.Join([]string{"Winter", "2026", "!"}, "")

// remember keeps the user's credentials in a "remember me" cookie, Base64
// encoded (scenario cookie-password); the safe twin keeps a random token.
func remember(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		c := &http.Cookie{Name: "remember_password", Value: base64.StdEncoding.EncodeToString([]byte("guest:" + fakeRememberPassword)),
			Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
		if safe {
			c.Name, c.Value = "remember_token", sessionToken()
		}
		w.Header().Set("Cache-Control", "no-store")
		http.SetCookie(w, c)
		render(w, http.StatusOK, "Remember Me", backLink+"<h1>Remember Me</h1><p>You will stay signed in on this device.</p>")
	}
}

// resetDone links to a help site from a page whose URL carries a reset
// token, with Referrer-Policy: unsafe-url, so the full URL goes to the other
// site (scenario referer-leak); the safe twin's policy sends only the origin.
func resetDone(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if safe {
			w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		} else {
			w.Header().Set("Referrer-Policy", "unsafe-url")
		}
		render(w, http.StatusOK, "Password Reset", backLink+`<h1>Password Reset</h1><p>Your password has been reset.</p>`+
			`<p><img src="https://cdn.example.net/badge.png" alt="" width="1" height="1"> `+
			`<a href="https://help.example.net/accounts">Help with your account</a></p>`)
	}
}

func crossOriginRoutes(mux *http.ServeMux) {
	for _, safe := range []bool{false, true} {
		prefix := ""
		if safe {
			prefix = "/safe"
		}
		mux.HandleFunc("GET "+prefix+"/reports/embedded", isolation(safe))
		mux.HandleFunc("GET "+prefix+"/preferences", preferences(safe))
		mux.HandleFunc("GET "+prefix+"/remember", remember(safe))
		mux.HandleFunc("GET "+prefix+"/reset/done", resetDone(safe))
	}
}
