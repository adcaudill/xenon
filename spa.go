package xenon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// A single-page application: every page is the same shell, and its script
// renders the content, so a crawler reading HTML sees no links or forms. The
// app's sign-in form posts normally to <base>/session.

const spaShell = `<!doctype html>
<html><head><meta charset="utf-8"><title>Xenon Widgets App</title></head>
<body><noscript>You need to enable JavaScript to run this app.</noscript>
<div id="root"></div>
<script src="%s/static/app.js"></script></body></html>`

// spaScript renders the app under its base path (/spa or /safe/spa).
const spaScript = `(function () {
  var base = location.pathname.indexOf("/safe/spa") === 0 ? "/safe/spa" : "/spa";
  var path = location.pathname.slice(base.length) || "/";
  var root = document.getElementById("root");
  function el(tag, attrs, text) {
    var e = document.createElement(tag);
    for (var k in attrs) { e.setAttribute(k, attrs[k]); }
    if (text) { e.textContent = text; }
    return e;
  }
  var nav = el("nav");
  [["/", "Home"], ["/login", "Sign in"], ["/catalog?category=widgets", "Catalog"]].forEach(function (l) {
    nav.appendChild(el("a", {href: base + l[0]}, l[1]));
    nav.appendChild(document.createTextNode(" "));
  });
  root.appendChild(nav);
  if (path === "/login") {
    root.appendChild(el("h1", {}, "Sign in"));
    var form = el("form", {method: "post", action: base + "/session"});
    form.appendChild(el("input", {name: "username", placeholder: "Username"}));
    form.appendChild(el("input", {type: "password", name: "password", placeholder: "Password"}));
    form.appendChild(el("button", {type: "submit"}, "Sign in"));
    root.appendChild(form);
  } else if (path === "/catalog") {
    root.appendChild(el("h1", {}, "Catalog"));
    root.appendChild(el("p", {}, "Widgets, gadgets, and gizmos."));
  } else {
    root.appendChild(el("h1", {}, "Xenon Widgets"));
    root.appendChild(el("p", {}, "Everything you need, rendered in your browser."));
  }
  var api = {"Accept": "application/json", "X-Widgets-Client": "web"};
  fetch(base + "/api/products?category=widgets", {headers: api});
  fetch(base + "/api/featured", {method: "POST", headers: Object.assign({"Content-Type": "application/json"}, api),
    body: JSON.stringify({filter: {limit: 3, sort: "popular"}})});
})();`

func spaBase(r *http.Request) string {
	if strings.HasPrefix(r.URL.Path, "/safe/spa") {
		return "/safe/spa"
	}
	return "/spa"
}

func (a *app) spaPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, spaShell, spaBase(r))
}

func (a *app) spaApp(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	fmt.Fprint(w, spaScript)
}

// The app's JSON API. The vulnerable endpoints build SQL from their input,
// and report database errors in the JSON response; the /safe/spa twins
// validate it. Requests without the app's client header are refused, as
// APIs that only serve their own front end do.

const spaProducts = `[{"id":1,"name":"Widget"},{"id":2,"name":"Gadget"},{"id":3,"name":"Gizmo"}]`

func jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	b, _ := json.Marshal(map[string]string{"error": msg})
	_, _ = w.Write(b)
}

func spaClient(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-Widgets-Client") == "" {
		jsonError(w, http.StatusBadRequest, "unsupported client")
		return false
	}
	return true
}

// mysqlSyntaxError is MySQL's message for a statement broken at near.
func mysqlSyntaxError(near string) string {
	return "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version " +
		"for the right syntax to use near '" + near + "' at line 1"
}

// spaProductsAPI simulates ... WHERE category = '<category>' (scenario
// spa-sqli-api-query).
func (a *app) spaProductsAPI(w http.ResponseWriter, r *http.Request) {
	if !spaClient(w, r) {
		return
	}
	c := r.URL.Query().Get("category")
	if i := strings.IndexByte(c, '\''); i >= 0 && strings.Count(c, "'")%2 == 1 {
		jsonError(w, http.StatusInternalServerError, mysqlSyntaxError(c[i:]+"'"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, spaProducts)
}

func (a *app) safeSPAProductsAPI(w http.ResponseWriter, r *http.Request) {
	if !spaClient(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, "[]")
}

// spaFeatured simulates ... LIMIT <filter.limit> from a JSON body (scenario
// spa-sqli-api-json).
func (a *app) spaFeatured(w http.ResponseWriter, r *http.Request) {
	if !spaClient(w, r) {
		return
	}
	var body struct {
		Filter struct {
			Limit json.RawMessage `json:"limit"`
		} `json:"filter"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	limit := strings.Trim(string(body.Filter.Limit), `"`)
	if _, err := strconv.Atoi(limit); err != nil && limit != "" {
		jsonError(w, http.StatusInternalServerError, mysqlSyntaxError(limit))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, spaProducts)
}

func (a *app) safeSPAFeatured(w http.ResponseWriter, r *http.Request) {
	if !spaClient(w, r) {
		return
	}
	var body struct {
		Filter struct {
			Limit int `json:"limit"`
		} `json:"filter"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid request")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, spaProducts)
}

// spaSession tells unknown usernames apart from wrong passwords (scenario
// spa-user-enum); only rendering the app reveals the form.
func (a *app) spaSession(w http.ResponseWriter, r *http.Request) {
	user := r.PostFormValue("username")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	if _, known := accounts[user]; known {
		fmt.Fprint(w, "<p>Incorrect password. <a href=\"/spa/login\">Try again</a></p>")
		return
	}
	fmt.Fprint(w, "<p>No account with that username. <a href=\"/spa/login\">Try again</a></p>")
}

// safeSPASession answers every failure the same way (scenario
// spa-user-enum-safe).
func (a *app) safeSPASession(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	fmt.Fprint(w, "<p>Invalid username or password. <a href=\"/safe/spa/login\">Try again</a></p>")
}
