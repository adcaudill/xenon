package xenon

import (
	"encoding/base64"
	"regexp"
	"testing"
)

func TestViewStatePages(t *testing.T) {
	srv := newServer(t)
	val := regexp.MustCompile(`name="(?:__VIEWSTATE|javax\.faces\.ViewState)"[^>]*value="([^"]+)"`)
	state := func(path string) []byte {
		t.Helper()
		m := val.FindStringSubmatch(get(t, srv, path).body)
		if m == nil {
			t.Fatalf("%s: no state", path)
		}
		d, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil {
			return nil
		}
		return d
	}
	if d := state("/legacy/profile.aspx"); len(d) != len(aspState) || d[0] != 0xff {
		t.Errorf("no-MAC state: %x", d)
	}
	if d := state("/safe/legacy/profile.aspx"); len(d) != len(aspState)+20 {
		t.Errorf("MAC'd state: %d bytes", len(d))
	}
	if d := state("/jsf/catalog.xhtml"); len(d) < 4 || d[0] != 0xac || d[1] != 0xed {
		t.Errorf("JSF state: %x", d)
	}
	if d := state("/safe/jsf/catalog.xhtml"); d != nil {
		t.Errorf("server-side ID decoded: %x", d)
	}
}
