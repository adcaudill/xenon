package xenon

import (
	"html"
	"net/http"
)

// The greeting cards page reflects ?name= HTML-escaped (so braces survive)
// inside an AngularJS app (scenario csti-angular); the safe twin reflects it
// inside an ng-non-bindable element. Instead of AngularJS, the page loads a
// stand-in that interpolates only {{<integer> * <integer>}} inside ng-app
// (skipping ng-non-bindable): it evaluates nothing else, so nothing an
// attacker sends can run.

const angularStandIn = `/* xenon stand-in for AngularJS: interpolates only {{<integer>*<integer>}}. */
(function () {
  window.angular = {version: {full: "1.8.3-xenon"}};
  function walk(node) {
    if (node.nodeType === 1 && node.hasAttribute("ng-non-bindable")) return;
    if (node.nodeType === 3) {
      node.nodeValue = node.nodeValue.replace(/\{\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}\}/g,
        function (_, a, b) { return String(Number(a) * Number(b)); });
      return;
    }
    for (var c = node.firstChild; c; c = c.nextSibling) walk(c);
  }
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[ng-app]").forEach(walk);
  });
})();
`

func angularScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write([]byte(angularStandIn))
}

func cardsPage(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if name == "" {
			name = "friend"
		}
		greeting := "<p>Dear " + html.EscapeString(name) + ", happy birthday!</p>"
		title := "Greeting Cards"
		if safe {
			greeting = "<p ng-non-bindable>Dear " + html.EscapeString(name) + ", happy birthday!</p>"
			title += " (safe)"
		}
		render(w, http.StatusOK, title, backLink+`<script src="/static/js/angular.min.js"></script>`+
			`<div ng-app><h1>`+title+`</h1>`+greeting+`</div>`)
	}
}

func cstiRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /static/js/angular.min.js", angularScript)
	mux.HandleFunc("GET /cards", cardsPage(false))
	mux.HandleFunc("GET /safe/cards", cardsPage(true))
}
