package xenon

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Xenon Market, at /market/: a single-page app routed by the fragment
// (#/lookup), modeled on OWASP Juice Shop. Its shell is an empty custom
// element (<app-root>), its script's router table names its routes, and
// its forms send JSON from script. A scanner reading HTML sees none of it.

const marketShell = `<!doctype html>
<html><head><meta charset="utf-8"><title>Xenon Market</title></head>
<body class="market">
  <app-root></app-root>
<script src="/market/main.js" type="module"></script></body></html>`

// marketScript is the app: a router table (minified Angular's shape), a
// navigation with query parameters, and the account page's address,
// which no HTML links to.
const marketScript = `const routes = [{path:` + "`home`" + `}, {path:` + "`lookup`" + `}, {path:` + "`feedback`" + `}, {path:` + "`orders`" + `}, {path:` + "`about`" + `}];
const ACCOUNT = "/market/account";
function lookupFor(t) { router.navigate([` + "`/lookup`" + `], {queryParams: {ref: t}}); }
const router = { navigate: function (r, o) { location.hash = r[0] + "?" + new URLSearchParams(o.queryParams); } };
function el(tag, attrs, text) {
  const e = document.createElement(tag);
  for (const k in attrs) { e.setAttribute(k, attrs[k]); }
  if (text) { e.textContent = text; }
  return e;
}
function render() {
  const root = document.querySelector("app-root");
  root.innerHTML = "";
  const [path, query] = (location.hash.slice(1) || "/home").split("?");
  const params = new URLSearchParams(query || "");
  const nav = el("nav");
  for (const r of routes) { nav.appendChild(el("a", {href: "#/" + r.path}, r.path)); nav.appendChild(document.createTextNode(" ")); }
  root.appendChild(nav);
  const main = el("main");
  root.appendChild(main);
  if (path === "/lookup") {
    // The reference, written as markup (scenario market-dom-xss).
    const out = el("p", {id: "results"});
    main.appendChild(out);
    out.innerHTML = "Results for " + (params.get("ref") || "nothing");
  } else if (path === "/feedback") {
    // Sent as JSON from script; the form has no action (scenario
    // market-feedback-sqli).
    const form = el("form", {id: "feedback-form", novalidate: ""});
    form.appendChild(el("textarea", {id: "comment", "aria-label": "Your comment"}));
    form.appendChild(el("input", {id: "rating", type: "number", min: "1", max: "5", "aria-label": "Rating"}));
    form.appendChild(el("button", {type: "submit"}, "Submit"));
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      fetch("/market/api/feedback", {method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({comment: form.querySelector("#comment").value, rating: Number(form.querySelector("#rating").value)})});
    });
    main.appendChild(form);
  } else if (path === "/orders") {
    // The order, by an id in the path (scenario market-order-nosqli), and
    // the bulk order lines, evaluated (scenario market-sandbox-code).
    fetch("/market/api/orders/1");
    fetch("/market/api/bulk", {method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({lines: "[12,13]"})});
    main.appendChild(el("p", {}, "Your orders"));
  } else {
    main.appendChild(el("h1", {}, "Xenon Market"));
  }
}
window.addEventListener("hashchange", render);
render();
`

func (a *app) marketPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, marketShell)
}

func marketMain(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	fmt.Fprint(w, marketScript)
}

// marketFeedback simulates INSERT ... VALUES ('<comment>', <rating>),
// reporting MySQL's error (scenario market-feedback-sqli).
func marketFeedback(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Comment string `json:"comment"`
		Rating  int    `json:"rating"`
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if json.Unmarshal(b, &v) != nil {
		jsonError(w, http.StatusBadRequest, "bad request")
		return
	}
	if i := strings.IndexByte(v.Comment, '\''); i >= 0 && strings.Count(v.Comment, "'")%2 == 1 {
		jsonError(w, http.StatusInternalServerError, mysqlSyntaxError(v.Comment[i:]+"', "+strconv.Itoa(v.Rating)+")"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"status":"success"}`)
}

// marketOrder simulates a document database's $where: "this.orderId ===
// '<id>'", a JavaScript expression (scenario market-order-nosqli).
func marketOrder(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if strings.Count(strings.ReplaceAll(id, `\'`, ""), "'")%2 == 1 {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "<html><title>SyntaxError: Invalid or unexpected token</title><body>SyntaxError: Invalid or unexpected token</body></html>")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	b, _ := json.Marshal(map[string]any{"status": "success", "data": []map[string]string{{"orderId": id}}})
	_, _ = w.Write(b)
}

// bulkLines is what the order lines' sandbox parses: an array of numbers,
// or an empty string.
var bulkLines = regexp.MustCompile(`^(?:\[[0-9,]*\]|''|"")$`)

// marketBulk evaluates the order lines in a JavaScript sandbox, whose
// result isn't shown, only its parser's errors (scenario
// market-sandbox-code: Juice Shop's B2B orders).
func marketBulk(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Lines string `json:"lines"`
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if json.Unmarshal(b, &v) != nil {
		jsonError(w, http.StatusBadRequest, "bad request")
		return
	}
	if !bulkLines.MatchString(v.Lines) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "<html><body><pre>Error: Line 1: Unexpected token ILLEGAL\n    at throwError (/srv/market/node_modules/notevil/node_modules/esprima/esprima.js:1161:21)</pre></body></html>")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"orderNo":"M-1001"}`)
}

// The account page: server-rendered, named only in the app's script. Its
// form saves a display name and redirects back to the page showing it,
// which evaluates #{a*b} in the name (scenario market-account-ssti:
// Juice Shop's /profile). Each save is its own (?saved=n), so scanners'
// requests at once don't show each other's.
var (
	marketMu    sync.Mutex
	marketNames = map[string]string{}
	marketSaves int
	hashExpr    = regexp.MustCompile(`#\{\s*(\d+)\s*\*\s*(\d+)\s*\}`)
)

func marketAccount(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		marketMu.Lock()
		marketSaves++
		id := strconv.Itoa(marketSaves)
		if len(marketNames) > 1000 {
			marketNames = map[string]string{}
		}
		marketNames[id] = strings.TrimSpace(r.PostFormValue("name"))
		marketMu.Unlock()
		http.Redirect(w, r, "/market/account?saved="+id, http.StatusFound)
		return
	}
	marketMu.Lock()
	name, ok := marketNames[r.URL.Query().Get("saved")]
	marketMu.Unlock()
	if !ok {
		name = "guest"
	}
	shown := hashExpr.ReplaceAllStringFunc(html.EscapeString(name), func(m string) string {
		s := hashExpr.FindStringSubmatch(m)
		x, _ := strconv.Atoi(s[1])
		y, _ := strconv.Atoi(s[2])
		return strconv.Itoa(x * y)
	})
	render(w, http.StatusOK, "Xenon Market Account", backLink+`<h1>Your account</h1><p>Signed in as `+shown+`</p>
<form method="post" action="/market/account"><input name="name" value="`+html.EscapeString(name)+`"><button>Save</button></form>`)
}
