package xenon

import (
	"encoding/base64"
	"net/http"
)

// State in pages' forms that a client could forge, as ASP.NET WebForms and
// JSF write it. Nothing is ever deserialized here: a posted form just
// renders the page again.
//
//   - /legacy/profile.aspx: a __VIEWSTATE in Microsoft's ObjectStateFormatter
//     format with no MAC after it (scenario viewstate-no-mac); the safe twin
//     has a 20-byte MAC (HMAC-SHA1's length).
//   - /jsf/catalog.xhtml: a javax.faces.ViewState that is a plain Java
//     serialized object, a string (scenario jsf-viewstate-unencrypted); the
//     safe twin's is a server-side state ID.

// aspState is Pair(Pair("783430495", Pair(ArrayList["Text", "alice"], null)),
// null): the shape of a small WebForms page's state.
var aspState = func() []byte {
	b := []byte{0xff, 0x01, 0x0f, 0x0f, 0x05, 0x09}
	b = append(b, "783430495"...)
	b = append(b, 0x0f, 0x16, 0x02, 0x05, 0x04, 'T', 'e', 'x', 't', 0x05, 0x05, 'a', 'l', 'i', 'c', 'e', 0x64, 0x64)
	return b
}()

// jsfState is a Java serialized String, "xenon catalog view".
var jsfState = append([]byte{0xac, 0xed, 0x00, 0x05, 0x74, 0x00, 0x12}, "xenon catalog view"...)

func (a *app) aspxProfile(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		state, title := aspState, "Profile"
		if safe {
			state, title = append(append([]byte{}, aspState...), []byte("xenon-hmac-sha1-0000")...), "Profile (safe)"
		}
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1><form method="post">
<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="`+base64.StdEncoding.EncodeToString(state)+`" />
<input type="text" name="Name" value="alice" /> <input type="submit" name="Save" value="Save" /></form>`)
	}
}

func (a *app) jsfCatalog(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		value, title := base64.StdEncoding.EncodeToString(jsfState), "Catalog"
		if safe {
			value, title = "-5633842225727796144:-2534391731142407770", "Catalog (safe)"
		}
		render(w, http.StatusOK, title, backLink+`<h1>`+title+`</h1><form id="catalog" method="post">
<input type="text" name="catalog:query" value="widgets" /> <input type="submit" name="catalog:search" value="Search" />
<input type="hidden" name="javax.faces.ViewState" id="j_id1:javax.faces.ViewState:0" value="`+value+`" autocomplete="off" /></form>`)
	}
}
