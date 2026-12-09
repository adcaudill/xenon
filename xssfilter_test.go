package xenon

import (
	"net/url"
	"strings"
	"testing"
)

func TestFilteredXSSPages(t *testing.T) {
	srv := newServer(t)
	q := url.QueryEscape
	bs := `\`
	for _, tt := range []struct{ path, want string }{
		{"/vote?review=" + q(`a'b`), `vote('a&#39;b')`},
		{"/safe/vote?review=" + q(`a'b`), `vote('a` + bs + `u0027b')`},
		{"/suggest?term=" + q(`a'`+bs), `'a` + bs + `'` + bs + `'`},
		{"/safe/suggest?term=" + q(`a'`+bs), `'a` + bs + `u0027` + bs + bs + `'`},
	} {
		if r := get(t, srv, tt.path); !strings.Contains(r.body, tt.want) {
			t.Errorf("%s: no %s", tt.path, tt.want)
		}
	}
}
