package xenon

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
)

// Simulated accounts: username -> password.
var accounts = map[string]string{
	"admin":             "admin123",
	"admin@example.com": "admin",
	"test@example.com":  "test",
}

const loginFormTmpl = backLink + `
<h1>Login%s</h1>
<form method="post" action="%s" class="stacked">
  <label for="username">Username:</label>
  <input type="text" id="username" name="username">
  <label for="password">Password:</label>
  <input type="password" id="password" name="password">
  <button type="submit">Login</button>
</form>
<div style="margin-top:18px; text-align:center;"><a href="%s" class="back-link">Forgot your password?</a></div>
`

func loginBody(safe bool) string {
	if safe {
		return fmt.Sprintf(loginFormTmpl, " (safe)", "/safe/login", "/safe/reset")
	}
	return fmt.Sprintf(loginFormTmpl, "", "/login", "/reset")
}

func (a *app) loginForm(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "Login", loginBody(safe))
	}
}

func sessionToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// loginPost only "hashes" passwords for known users, so they take longer to
// reject (scenario user-enum-login-timing).
func (a *app) loginPost(w http.ResponseWriter, r *http.Request) {
	user, pass := r.PostFormValue("username"), r.PostFormValue("password")
	want, known := accounts[user]
	if known {
		a.sleep(r.Context(), a.opts.TimingDelay)
	}
	if known && pass == want {
		// Session cookie intentionally lacks Secure.
		tok := sessionToken()
		a.sessions.Store(tok, user)
		http.SetCookie(w, &http.Cookie{Name: "session", Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode}) //nolint:gosec // missing Secure is part of the scenario
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	render(w, http.StatusUnauthorized, "Login", loginBody(false)+alertError("Login Failed:", "Invalid username or password."))
}

// safeLoginPost spends the same time on every attempt (scenario user-enum-login-safe).
func (a *app) safeLoginPost(w http.ResponseWriter, r *http.Request) {
	user, pass := r.PostFormValue("username"), r.PostFormValue("password")
	a.sleep(r.Context(), a.opts.TimingDelay)
	want, known := accounts[user]
	if known && subtle.ConstantTimeCompare([]byte(pass), []byte(want)) == 1 {
		tok := sessionToken()
		a.sessions.Store(tok, user)
		http.SetCookie(w, &http.Cookie{Name: "session", Value: tok, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	render(w, http.StatusUnauthorized, "Login", loginBody(true)+alertError("Login Failed:", "Invalid username or password."))
}

const resetFormTmpl = `<div style="margin-bottom:10px;"><a href="%s" class="back-link">&larr; Back to Login</a></div>
<h1>Reset Password%s</h1>
<form method="post" action="%s" class="stacked">
  <label for="username">Username:</label>
  <input type="text" id="username" name="username">
  <button type="submit">Reset Password</button>
</form>
`

func resetBody(safe bool) string {
	if safe {
		return fmt.Sprintf(resetFormTmpl, "/safe/login", " (safe)", "/safe/reset")
	}
	return fmt.Sprintf(resetFormTmpl, "/login", "", "/reset")
}

func (a *app) resetForm(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "Reset Password", resetBody(safe))
	}
}

const resetSent = "If this account exists, a password reset link will be sent to your email."

// resetPost reveals whether the account exists, by message and by timing
// (scenario user-enum-reset).
func (a *app) resetPost(w http.ResponseWriter, r *http.Request) {
	if _, known := accounts[r.PostFormValue("username")]; known {
		a.sleep(r.Context(), a.opts.TimingDelay)
		render(w, http.StatusOK, "Reset Password", resetBody(false)+alertInfo("Reset Requested:", resetSent))
		return
	}
	render(w, http.StatusOK, "Reset Password", resetBody(false)+alertError("Reset Failed:", "User not found."))
}

// safeResetPost responds identically for every username (scenario user-enum-reset-safe).
func (a *app) safeResetPost(w http.ResponseWriter, r *http.Request) {
	a.sleep(r.Context(), a.opts.TimingDelay)
	render(w, http.StatusOK, "Reset Password", resetBody(true)+alertInfo("Reset Requested:", resetSent))
}
