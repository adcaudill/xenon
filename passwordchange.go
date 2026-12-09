package xenon

import "net/http"

// changePasswordForm is the account's password change form; current says
// it asks for the current password (the safe twin).
func changePasswordForm(action string, current bool) string {
	cur := ""
	if current {
		cur = `
  <label for="current">Current password</label>
  <input type="password" id="current" name="current_password" autocomplete="current-password" />`
	}
	return backLink + `<h1>Change Password</h1>
<form method="post" action="` + action + `">
  <input type="hidden" name="csrf_token" value="` + sessionToken() + `" />` + cur + `
  <label for="new">New password</label>
  <input type="password" id="new" name="new_password" autocomplete="new-password" />
  <label for="confirm">Confirm new password</label>
  <input type="password" id="confirm" name="confirm_password" autocomplete="new-password" />
  <button type="submit">Change password</button>
</form>`
}

// accountPassword changes the password without asking for the current one
// (scenario password-change-no-current). Nothing changes: posts are
// refused.
func (a *app) accountPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		render(w, http.StatusForbidden, "Xenon Change Password", backLink+alertError("Not changed:", "this demo changes no passwords."))
		return
	}
	render(w, http.StatusOK, "Xenon Change Password", changePasswordForm("/account/password", false))
}

func (a *app) safeAccountPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		render(w, http.StatusForbidden, "Xenon Change Password", backLink+alertError("Not changed:", "this demo changes no passwords."))
		return
	}
	render(w, http.StatusOK, "Xenon Change Password", changePasswordForm("/safe/account/password", true))
}
