package xenon

import (
	"strings"
	"testing"
)

func TestCSTIPages(t *testing.T) {
	srv := newServer(t)
	r := get(t, srv, "/cards?name="+"x%7B%7B7*7%7D%7D")
	if !strings.Contains(r.body, "<div ng-app>") || !strings.Contains(r.body, "Dear x{{7*7}}") {
		t.Errorf("/cards: %s", r.body)
	}
	if r := get(t, srv, "/safe/cards?name=x"); !strings.Contains(r.body, "<p ng-non-bindable>Dear x") {
		t.Errorf("/safe/cards: %s", r.body)
	}
	js := get(t, srv, "/static/js/angular.min.js").body
	if strings.Contains(js, "eval") || strings.Contains(js, "Function(") || !strings.Contains(js, `\d{1,6}`) {
		t.Error("the stand-in must only multiply integers")
	}
}
