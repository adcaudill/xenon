package xenon

import (
	"net/url"
	"testing"
)

func TestNoSQLCatalog(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/nosql/catalog?category=tools"), 200, "Claw Hammer", "Socket Set")
	mustNot(t, get(t, srv, "/nosql/catalog?category=tools"), "Garden Gnome")
	must(t, get(t, srv, "/nosql/catalog?category%5B%24ne%5D=zz"), 200, "Claw Hammer", "Garden Gnome")
	must(t, get(t, srv, "/nosql/catalog?category%5B%24yw%5D=1"), 500, "unknown operator: $yw")
	r := get(t, srv, "/safe/nosql/catalog?category%5B%24ne%5D=zz")
	must(t, r, 200)
	mustNot(t, r, "Claw Hammer", "unknown operator")
}

func TestNoSQLLogin(t *testing.T) {
	srv := newServer(t)
	must(t, post(t, srv, "/nosql/login", url.Values{"username": {"storeadmin"}, "password": {"guess"}}), 200, "Wrong username")
	must(t, post(t, srv, "/nosql/login", url.Values{"username[$ne]": {"a"}, "password[$ne]": {"b"}}), 200, "Welcome back")
	must(t, post(t, srv, "/safe/nosql/login", url.Values{"username[$ne]": {"a"}, "password[$ne]": {"b"}}), 200, "Wrong username")
}
