package xenon

import (
	"net/url"
	"strings"
	"testing"
)

func TestStore(t *testing.T) {
	srv := newServer(t)
	a, b := get(t, srv, "/safe/goods/item?id=3").body, get(t, srv, "/safe/goods/item?id=3").body
	if a == b {
		t.Error("two loads of an item page were the same")
	}
	if !strings.Contains(get(t, srv, "/goods/item?id="+url.QueryEscape("3 AND 1=1")).body, "Price:") ||
		!strings.Contains(get(t, srv, "/goods/item?id="+url.QueryEscape("3 AND 1=2")).body, "No item matches") {
		t.Error("the boolean condition isn't applied")
	}
	if !strings.Contains(get(t, srv, "/safe/goods/item?id="+url.QueryEscape("3 AND 1=1")).body, "No item matches") {
		t.Error("the safe twin applied a condition")
	}
	if s := get(t, srv, "/safe/goods/search?q="+url.QueryEscape("<b>")).body; strings.Contains(s, "<b>") || !strings.Contains(s, "&lt;b&gt;") {
		t.Error("search not escaped")
	}
}
