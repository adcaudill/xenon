package xenon

import (
	"fmt"
	"html"
	"net/http"
	"strings"
)

// reportExport names its download after the name parameter. The
// vulnerable one writes it raw into Content-Disposition, so a quote in it
// ends the file name and adds parameters (scenario
// download-filename-injection); the safe one escapes it as RFC 6266 says.
func (a *app) reportExport(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if name == "" {
			name = "report.csv"
		}
		if safe {
			name = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", "", "\n", "").Replace(name)
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		_, _ = w.Write([]byte("month,total\njanuary,10\n"))
	}
}

// productLookup takes a product code. The vulnerable one passes it straight to
// string functions, and prints PHP's warning when it is an array (scenario
// type-confusion); the safe one checks its type first.
func (a *app) productLookup(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		code := q.Get("code")
		_, array := q["code[]"]
		if array && !safe {
			render(w, http.StatusOK, "Lookup", backLink+`<h1>Lookup</h1>`+
				`<p><b>Warning</b>: strtoupper() expects parameter 1 to be string, array given in /var/www/lookup.php on line 8</p>`)
			return
		}
		if array {
			render(w, http.StatusBadRequest, "Lookup", backLink+`<h1>Lookup</h1><p>Enter one product code.</p>`)
			return
		}
		render(w, http.StatusOK, "Lookup", backLink+fmt.Sprintf(`<h1>Lookup</h1><p>No product %s.</p>`, html.EscapeString(strings.ToUpper(code))))
	}
}
