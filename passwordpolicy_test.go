package xenon

import (
	"net/url"
	"testing"
)

func TestClubPages(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/club/join"), 200, `maxlength="16"`, `onpaste="return false"`, "first pet")
	mustNot(t, get(t, srv, "/safe/club/join"), "maxlength", "onpaste", "first pet")
	form := func(email, pw string) url.Values {
		return url.Values{"username": {"yw"}, "email": {email}, "password": {pw}, "confirm": {pw}}
	}
	must(t, post(t, srv, "/club/join", form("not-an-email", "lowercaseonly")), 200, "valid email", "uppercase letter and a digit")
	must(t, post(t, srv, "/club/join", form("a@example.com", "Abcdefg1")), 200, "Check your email")
	must(t, post(t, srv, "/club/apply", form("not-an-email", "abcdef")), 200, "special character")
	must(t, post(t, srv, "/safe/club/apply", form("not-an-email", "short")), 200, "15 characters")
	must(t, post(t, srv, "/club/password", url.Values{"current": {"x"}, "new_password": {"Abcdefg1"}, "confirm": {"Abcdefg1"}}), 200, "Current password is incorrect")
	must(t, get(t, srv, "/club/password"), 200, "/[A-Z]/")
}
