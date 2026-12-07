package xenon

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
)

// Simulated MongoDB queries behind an Express-style application: query
// strings and forms are parsed like qs, so name[$op]=x arrives as the
// object {name: {$op: x}}. Nothing is stored; the "collections" are fixed.

var catalog = []struct{ name, category string }{
	{"Claw Hammer", "tools"}, {"Socket Set", "tools"}, {"Garden Gnome", "garden"}, {"Watering Can", "garden"},
}

// nosqlValue is a qs-parsed field: a string, or an operator and its
// argument.
type nosqlValue struct {
	op, arg string
	isOp    bool
}

func nosqlField(v url.Values, name string) nosqlValue {
	for k, vs := range v {
		if strings.HasPrefix(k, name+"[") && strings.HasSuffix(k, "]") && len(vs) > 0 {
			return nosqlValue{op: k[len(name)+1 : len(k)-1], arg: vs[0], isOp: true}
		}
	}
	return nosqlValue{arg: v.Get(name)}
}

// cast is what String() makes of a qs-parsed field: "[object Object]" for
// operators.
func (f nosqlValue) cast() nosqlValue {
	if f.isOp {
		return nosqlValue{arg: "[object Object]"}
	}
	return f
}

// matches evaluates the field's condition on a document value, as MongoDB
// would; unknown operators fail the query.
func (f nosqlValue) matches(doc string) (bool, error) {
	if !f.isOp {
		return doc == f.arg, nil
	}
	switch f.op {
	case "$eq":
		return doc == f.arg, nil
	case "$ne":
		return doc != f.arg, nil
	case "$gt":
		return doc > f.arg, nil
	case "$lt":
		return doc < f.arg, nil
	case "$in":
		return doc == f.arg, nil
	case "$regex":
		return strings.Contains(doc, f.arg), nil
	}
	return false, fmt.Errorf("MongoServerError: unknown operator: %s", f.op)
}

const catalogForm = backLink + `
<h1>Catalog%s</h1>
<form method="get" action="%s"><input name="category" value="tools"><button>Browse</button></form>
`

// nosqlCatalog simulates db.products.find({category: req.query.category})
// with errors shown (scenario nosqli-catalog), or, safe, with the category
// cast to a string (nosqli-catalog-safe).
func (a *app) nosqlCatalog(safe bool) http.HandlerFunc {
	path, title := "/nosql/catalog", ""
	if safe {
		path, title = "/safe/nosql/catalog", " (safe)"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		f := nosqlField(r.URL.Query(), "category")
		if safe {
			f = f.cast()
		}
		body := fmt.Sprintf(catalogForm, title, path)
		var items []string
		for _, p := range catalog {
			ok, err := f.matches(p.category)
			if err != nil {
				render(w, http.StatusInternalServerError, "Catalog", body+alertError("Error:", html.EscapeString(err.Error())))
				return
			}
			if ok {
				items = append(items, "<li>"+html.EscapeString(p.name)+"</li>")
			}
		}
		render(w, http.StatusOK, "Catalog", body+"<ul>"+strings.Join(items, "")+"</ul>")
	}
}

const nosqlLoginForm = backLink + `
<h1>Store Sign-in%s</h1>
<form method="post" action="%s">
  <input name="username" value="">
  <input type="password" name="password" value="">
  <button type="submit">Sign in</button>
</form>
`

// nosqlLogin simulates db.users.findOne({username, password}) with errors
// hidden (scenario nosqli-login): {"$ne": ...} on both signs in as the first
// user. Safe (nosqli-login-safe), both are cast to strings.
func (a *app) nosqlLogin(safe bool) http.HandlerFunc {
	path, title := "/nosql/login", ""
	if safe {
		path, title = "/safe/nosql/login", " (safe)"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		form := fmt.Sprintf(nosqlLoginForm, title, path)
		if r.Method != http.MethodPost {
			render(w, http.StatusOK, "Store Sign-in", form)
			return
		}
		_ = r.ParseForm()
		u, p := nosqlField(r.PostForm, "username"), nosqlField(r.PostForm, "password")
		if safe {
			u, p = u.cast(), p.cast()
		}
		// One account; its password is never guessable.
		okU, err1 := u.matches("storeadmin")
		okP, err2 := p.matches("x-" + a.jwtSecret)
		if err1 != nil || err2 != nil {
			render(w, http.StatusInternalServerError, "Store Sign-in", form+alertError("Error:", "Something went wrong."))
			return
		}
		if okU && okP {
			render(w, http.StatusOK, "Store Sign-in", form+alertInfo("Welcome back,", "storeadmin."))
			return
		}
		render(w, http.StatusOK, "Store Sign-in", form+alertError("Sign-in failed:", "Wrong username or password."))
	}
}
