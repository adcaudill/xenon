package xenon

import (
	"net/url"
	"strings"
	"testing"
)

func TestCodeInjectionPages(t *testing.T) {
	srv := newServer(t)
	q := url.QueryEscape
	for _, tt := range []struct {
		path   string
		status int
		want   string
	}{
		{"/tools/calc?expr=" + q("6*7"), 200, "<strong>42</strong>"},
		{"/tools/calc?expr=" + q("strrev('cba')"), 200, "<strong>abc</strong>"},
		{"/tools/calc?expr=" + q("6*7'"), 200, "eval()'d code"},
		{"/safe/tools/calc?expr=" + q("strrev('cba')"), 200, "invalid expression"},
		{"/greeting?name=" + q("friend'+'cba'[::-1]+'"), 200, "Hello, friendabc"},
		{"/greeting?name=" + q("friend'+(lambda:'')()+'"), 200, "Hello, friend</p>"},
		{"/greeting?name=" + q("friend'"), 500, "Internal Server Error"},
		{"/safe/greeting?name=" + q("friend'+'cba'[::-1]+'"), 200, "[::-1]"},
		{"/notes/save?title=" + q("a'"), 500, "(eval at /app/notes.rb:12):1: syntax error"},
		{"/notes/save?title=" + q("a''"), 200, "Saved."},
		{"/safe/notes/save?title=" + q("a'"), 200, "Saved."},
		{"/events/log?name=" + q("signup'+(()=>'')()+'"), 200, "Thanks."},
		{"/events/log?name=" + q("signup'+(()=>'')())+'"), 500, "went wrong"},
		{"/events/log?name=" + q("signup'"), 500, "went wrong"},
		{"/safe/events/log?name=" + q("signup'"), 200, "Thanks."},
	} {
		r := get(t, srv, tt.path)
		if r.status != tt.status || !strings.Contains(r.body, tt.want) {
			t.Errorf("%s: %d, no %q", tt.path, r.status, tt.want)
		}
	}
}
