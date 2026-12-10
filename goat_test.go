package xenon

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestGoatLessons(t *testing.T) {
	srv := newServer(t)
	output := func(path string) string {
		t.Helper()
		var v struct{ Output string }
		_ = json.Unmarshal([]byte(get(t, srv, path).body), &v)
		return v.Output
	}
	if o := output("/lessons/charge?card=" + url.QueryEscape("<b>x</b>")); !strings.Contains(o, "card: <b>x</b><hr />") {
		t.Errorf("charge: %s", o)
	}
	if o := output("/safe/lessons/charge?card=" + url.QueryEscape("<b>x</b>")); !strings.Contains(o, "card: &lt;b&gt;x") {
		t.Errorf("safe charge: %s", o)
	}
	if r := get(t, srv, "/lessons/employees?last_name="+url.QueryEscape("Smith'")); !strings.Contains(r.body, "malformed string") {
		t.Errorf("employees: %s", r.body)
	}
	integer := "rO0ABXNyABFqYXZhLmxhbmcuSW50ZWdlchLioKT3gYc4AgABSQAFdmFsdWV4cgAQamF2YS5sYW5nLk51bWJlcoaslR0LlOCLAgAAeHAAAAAK"
	broken := base64.StdEncoding.EncodeToString([]byte("\xac\xed\x00\x05junk"))
	for path, want := range map[string]map[string]string{
		"/lessons/task":      {integer: "VulnerableTaskHolder", broken: "does not match"},
		"/safe/lessons/task": {integer: "aren't accepted", broken: "aren't accepted"},
	} {
		for token, w := range want {
			if r := post(t, srv, path, url.Values{"token": {token}}); !strings.Contains(r.body, w) {
				t.Errorf("%s %s: %s", path, token[:8], r.body)
			}
		}
	}
}
