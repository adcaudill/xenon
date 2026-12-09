package xenon

import (
	"net/url"
	"strings"
	"testing"
)

func TestUIInjectionPages(t *testing.T) {
	srv := newServer(t)
	q := url.QueryEscape
	for _, tt := range []struct{ path, want string }{
		{"/theme?accent=" + q("red;position:fixed"), `border-color: red;position:fixed"`},
		{"/safe/theme?accent=" + q("red;position:fixed"), `border-color: teal"`},
		{"/banner?bg=" + q("red}#x{color:red"), `background: red}#x{color:red;`},
		{"/banner?bg=" + q("</style>"), `background: &lt;/style&gt;;`},
		{"/safe/banner?bg=" + q("red}#x{color:red"), `background: white;`},
		{"/print?stylesheet=" + q("https://elsewhere.example/a.css"), `href="https://elsewhere.example/a.css"`},
		{"/safe/print?style=" + q("https://elsewhere.example/a.css"), `href="/static/css/print-default.css"`},
		{"/story?back=" + q("//elsewhere.example/"), `href="//elsewhere.example/"`},
		{"/story?back=" + q("javascript:alert(1)"), `<a href="/">`},
		{"/safe/story?back=" + q("//elsewhere.example/"), `<a href="/">`},
		{"/account/sign-in?continue=" + q("https://elsewhere.example/"), `action="https://elsewhere.example/"`},
		{"/safe/account/sign-in?continue=" + q("https://elsewhere.example/"), `action="/safe/account/sign-in"`},
		{"/handbook/?base=" + q("https://elsewhere.example/"), `<base href="https://elsewhere.example/">`},
		{"/safe/handbook/?base=" + q("https://elsewhere.example/"), `<base href="/handbook/">`},
	} {
		r := get(t, srv, tt.path)
		if !strings.Contains(r.body, tt.want) {
			t.Errorf("%s: no %s", tt.path, tt.want)
		}
		if csp := r.header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self'") {
			t.Errorf("%s: CSP %q", tt.path, csp)
		}
	}
	if r := get(t, srv, "/handbook/js/handbook.js"); r.status != 200 {
		t.Errorf("handbook.js: %d", r.status)
	}
}
