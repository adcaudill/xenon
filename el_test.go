package xenon

import "testing"

func TestELQuote(t *testing.T) {
	srv := newServer(t)
	must(t, get(t, srv, "/quote?weight=1234*5678"), 200, "7006652 kg")
	must(t, get(t, srv, "/quote?weight=12'"), 500, "SpelParseException")
	r := get(t, srv, "/safe/quote?weight=1234*5678")
	must(t, r, 400, "must be a number")
	mustNot(t, r, "7006652")
}
