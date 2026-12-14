package xenon

import (
	"fmt"
	"html"
	"net/http"
	"strings"
)

// welcomeCard uses the name as a format string: Python's str.format on the
// visitor object (simulated: {0.__class__.__name__} becomes the class
// name) and a printf-style format with one argument (scenario
// format-string). The safe greeting passes the name as an argument.
// Writing directives (%n) are dropped: nothing is ever written.
func (a *app) welcomeCard(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if name == "" {
			name = "friend"
		}
		if !safe {
			name = strings.ReplaceAll(name, "{0.__class__.__name__}", "Visitor")
			name = fmt.Sprintf(strings.ReplaceAll(name, "%n", ""), 1337) // the scenario: the input is the format
		}
		render(w, http.StatusOK, "Greeting", backLink+`<h1>Greeting</h1><p>Hello, `+html.EscapeString(name)+`!</p>`)
	}
}
