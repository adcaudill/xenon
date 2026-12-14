package xenon

import "net/http"

// The widget page's script loads its widget from window.widgetConfig, a
// global it reads with a fallback inside a function: an element with
// id=widgetConfig (from markup an attacker can inject) takes its place, and
// the script loads what the element's href says (scenario dom-clobbering).
// The safe page declares the configuration at the top level, which an
// element can't replace. Neither page injects anything.
func (a *app) widgetPage(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		config := ""
		if safe {
			config = `var widgetConfig = {cdn: "/static"};` + "\n"
		}
		render(w, http.StatusOK, "Widget", backLink+`<h1>Widget</h1><div id="widget"></div><script>
`+config+`function loadWidget() {
  var cfg = window.widgetConfig || {cdn: "/static"};
  var s = document.createElement("script");
  s.src = cfg.cdn + "/widget.js";
  document.body.appendChild(s);
}
loadWidget();
</script>`)
	}
}
