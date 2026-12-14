package xenon

import (
	"html"
	"net/http"
	"net/url"
)

// The listing's pager links carry the sort order. The vulnerable page
// writes it HTML-encoded only, so an encoded "&" in it adds a parameter to
// the links (scenario hpp-client); the safe one URL-encodes it.
func (a *app) listing(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sort := r.URL.Query().Get("sort")
		if sort == "" {
			sort = "name"
		}
		v := sort
		if safe {
			v = url.QueryEscape(sort)
		}
		base := "/listing"
		if safe {
			base = "/safe/listing"
		}
		page := html.EscapeString(base + "?sort=" + v + "&page=")
		render(w, http.StatusOK, "Listing", backLink+`<h1>Listing</h1><p>Sorted by `+html.EscapeString(sort)+`.</p>`+
			`<p><a href="`+page+`1">1</a> <a href="`+page+`2">2</a> <a href="`+page+`3">3</a></p>`)
	}
}
