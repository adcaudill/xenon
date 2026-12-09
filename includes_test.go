package xenon

import (
	"net/url"
	"strings"
	"testing"
)

func TestIncludes(t *testing.T) {
	srv := newServer(t)
	q := url.QueryEscape
	for _, tt := range []struct{ path, want, not string }{
		{"/announce?msg=" + q(`a<!--#set var="v" value="b" --><!--#echo var="v" -->`), "ab", "<!--#"},
		{"/announce?msg=" + q(`<!--#exec cmd="id" -->`), "[an error occurred while processing the directive]", "uid="},
		{"/safe/announce?msg=" + q(`a<!--#set var="v" value="b" --><!--#echo var="v" -->`), "&lt;!--#set", ""},
		{"/offers?code=" + q(`c<esi:remove>m</esi:remove>d`), "Code cd applied", "esi:remove"},
		{"/offers?code=" + q(`<esi:include src="http://example.com/"/>`), "esi:include", ""},
		{"/safe/offers?code=" + q(`c<esi:remove>m</esi:remove>d`), "&lt;esi:remove&gt;", ""},
	} {
		r := get(t, srv, tt.path)
		if !strings.Contains(r.body, tt.want) || (tt.not != "" && strings.Contains(r.body, tt.not)) {
			t.Errorf("%s: want %q, not %q:\n%s", tt.path, tt.want, tt.not, r.body)
		}
	}
}
