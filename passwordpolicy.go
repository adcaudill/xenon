package xenon

import (
	"html"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"unicode/utf8"
)

// A club's registration and password change forms, with password rules
// NIST SP 800-63B-4 forbids or advises against. Nothing is ever stored:
// a registration that passes every check is answered "check your email"
// and forgotten, and a password change always fails ("Current password is
// incorrect").
//
//   - /club/join: a registration form whose password field has a pattern
//     requiring an uppercase letter and a digit (8 characters), a
//     maxlength of 16, and paste blocked, with a security question
//     (scenario password-policy-page). The server checks the same.
//   - /club/password: a password change form whose script requires an
//     uppercase letter and a digit (8 characters)
//     (password-policy-change).
//   - /club/apply: a registration form with no rules in the page; the
//     server requires a symbol and 6 to 32 characters
//     (password-policy-server).
//
// The safe twins require 15 characters, and nothing else.

var (
	reUpper  = regexp.MustCompile(`[A-Z]`)
	reDigit  = regexp.MustCompile(`[0-9]`)
	reSymbol = regexp.MustCompile(`[^A-Za-z0-9 ]`)
)

func clubPage(w http.ResponseWriter, title string, safe bool, msgs []string, body string) {
	if safe {
		title += " (safe)"
	}
	var m strings.Builder
	for _, s := range msgs {
		m.WriteString(`<p class="error">` + html.EscapeString(s) + `</p>`)
	}
	render(w, http.StatusOK, title, backLink+`<h1>`+html.EscapeString(title)+`</h1>`+m.String()+body)
}

// clubErrors checks a registration the way the server does: the email
// address, then the password's rules.
func clubErrors(r *http.Request, rules func(pw string) []string) []string {
	var errs []string
	if _, err := mail.ParseAddress(r.PostFormValue("email")); err != nil {
		errs = append(errs, "Enter a valid email address.")
	}
	pw := r.PostFormValue("password")
	errs = append(errs, rules(pw)...)
	if r.PostFormValue("confirm") != pw {
		errs = append(errs, "The passwords don't match.")
	}
	return errs
}

// commonParts are what the most common passwords are made of: the safe
// club refuses a password with any of them, as a blocklist of common and
// breached passwords would.
var commonParts = []string{"password", "passw0rd", "p@ssw0rd", "qwerty", "123456", "iloveyou", "welcome", "admin", "letmein"}

func safeRules(pw string) []string {
	if utf8.RuneCountInString(pw) < 15 {
		return []string{"Your password must be at least 15 characters long."}
	}
	lower := strings.ToLower(pw)
	for _, part := range commonParts {
		if strings.Contains(lower, part) {
			return []string{"That password is too common: it appears in lists of breached passwords. Choose another."}
		}
	}
	return nil
}

func (a *app) clubJoin(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rules := func(pw string) []string {
			var errs []string
			if n := utf8.RuneCountInString(pw); n < 8 || n > 16 {
				errs = append(errs, "Your password must be 8 to 16 characters long.")
			}
			if !reUpper.MatchString(pw) || !reDigit.MatchString(pw) {
				errs = append(errs, "Your password must contain an uppercase letter and a digit.")
			}
			return errs
		}
		if safe {
			rules = safeRules
		}
		var msgs []string
		if r.Method == http.MethodPost {
			if msgs = clubErrors(r, rules); len(msgs) == 0 {
				clubPage(w, "Join the Club", safe, nil, `<p>Thanks! Check your email to finish joining.</p>`)
				return
			}
		}
		pw := `type="password" name="password" autocomplete="new-password" required minlength="15"`
		extra := ""
		if !safe {
			pw = `type="password" name="password" autocomplete="new-password" required pattern="(?=.*[A-Z])(?=.*[0-9]).{8,}" maxlength="16" onpaste="return false"`
			extra = `<label>Security question <select name="security_question"><option value="pet">What was the name of your first pet?</option>
<option value="street">What street did you grow up on?</option></select></label>
<label>Security answer <input type="text" name="security_answer" required /></label>`
		}
		clubPage(w, "Join the Club", safe, msgs, `<form method="post">
<label>Username <input type="text" name="username" required /></label>
<label>Email <input type="email" name="email" required /></label>
<label>Password <input `+pw+` /></label>
<label>Confirm password <input type="password" name="confirm" autocomplete="new-password" required /></label>`+extra+`
<input type="submit" value="Join" /></form>`)
	}
}

func (a *app) clubPassword(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var msgs []string
		if r.Method == http.MethodPost {
			msgs = []string{"Current password is incorrect."} // nothing is ever changed
		}
		check := `if (pw.length < 8 || !/[A-Z]/.test(pw) || !/[0-9]/.test(pw)) msg = "Your new password must be at least 8 characters, with an uppercase letter and a digit.";`
		if safe {
			check = `if ([...pw].length < 15) msg = "Your new password must be at least 15 characters long.";`
		}
		clubPage(w, "Change Password", safe, msgs, `<form method="post" id="change" novalidate>
<label>Current password <input type="password" name="current" autocomplete="current-password" /></label>
<label>New password <input type="password" name="new_password" autocomplete="new-password" /></label>
<label>Confirm new password <input type="password" name="confirm" autocomplete="new-password" /></label>
<p id="msg" class="error"></p>
<input type="submit" value="Change password" /></form>
<script>
document.getElementById("change").addEventListener("submit", (e) => {
  const pw = e.target.new_password.value;
  let msg = "";
  `+check+`
  if (!msg && pw !== e.target.confirm.value) msg = "The passwords don't match.";
  document.getElementById("msg").textContent = msg;
  if (msg) e.preventDefault();
});
</script>`)
	}
}

func (a *app) clubApply(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rules := func(pw string) []string {
			var errs []string
			if n := utf8.RuneCountInString(pw); n < 6 || n > 32 {
				errs = append(errs, "Passwords must be 6 to 32 characters.")
			}
			if !reSymbol.MatchString(pw) {
				errs = append(errs, "Passwords must include a special character.")
			}
			return errs
		}
		if safe {
			rules = safeRules
		}
		var msgs []string
		if r.Method == http.MethodPost {
			if msgs = clubErrors(r, rules); len(msgs) == 0 {
				clubPage(w, "Apply for Membership", safe, nil, `<p>Thanks! Check your email to finish your application.</p>`)
				return
			}
		}
		clubPage(w, "Apply for Membership", safe, msgs, `<form method="post">
<label>Email <input type="email" name="email" required /></label>
<label>Password <input type="password" name="password" autocomplete="new-password" required /></label>
<label>Confirm password <input type="password" name="confirm" autocomplete="new-password" required /></label>
<input type="submit" value="Apply" /></form>`)
	}
}
