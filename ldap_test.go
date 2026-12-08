package xenon

import (
	"net/url"
	"testing"
)

func TestLDAPFilter(t *testing.T) {
	count := func(f string) int {
		t.Helper()
		found, err := ldapSearch(f)
		if err != nil {
			return -1
		}
		return len(found)
	}
	for f, want := range map[string]int{
		"(uid=alice)": 1, `(uid=\61lice)`: 1, "(uid=ali*)": 1, "(uid=*)": 4, "(uid=*li*)": 1, "(uid=a*e)": 1,
		"(&(objectClass=person)(uid=alice)(objectClass=*))": 1, "(&(objectClass=person)(uid=alice)(!(objectClass=*)))": 0,
		"(|(uid=alice)(uid=bob))": 2, "(uid=alice)(objectClass=*)": -1, "(cn=*an**)": -1, "(uid=alice))(": -1,
		"(uid=al(ice)": -1, `(uid=\6)`: -1, "uid=alice": -1, "(uid=zz)": 0,
	} {
		if got := count(f); got != want {
			t.Errorf("%s: %d, want %d", f, got, want)
		}
	}
	if e := ldapEscape(`a*(b)\`); e != `a\2a\28b\29\5c` {
		t.Errorf("escape: %s", e)
	}
}

func TestLDAPPages(t *testing.T) {
	srv := newServer(t)
	q := url.QueryEscape
	must(t, get(t, srv, "/directory/people?q=and"), 200, "Alice Anderson")
	must(t, get(t, srv, "/directory/people?q="+q("x)(")), 200, "Bad search filter")
	mustNot(t, get(t, srv, "/safe/directory/people?q="+q("x)(")), "Bad search filter")
	must(t, get(t, srv, "/directory/profile?uid="+q(`\61lice`)), 200, "Alice Anderson")
	must(t, get(t, srv, "/directory/profile?uid=ali*"), 200, "Alice Anderson")
	must(t, get(t, srv, "/safe/directory/profile?uid=ali*"), 200, "No such person")
	must(t, post(t, srv, "/directory/login", url.Values{"username": {"a*"}, "password": {"x"}}), 200, "password is incorrect")
	must(t, post(t, srv, "/safe/directory/login", url.Values{"username": {"a*"}, "password": {"x"}}), 200, "no account")
	must(t, post(t, srv, "/directory/login", url.Values{"username": {"alice"}, "password": {"alice"}}), 200, "password is incorrect")
}
