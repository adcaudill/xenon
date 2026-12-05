package xenon

import (
	"net/http"
)

// phpinfo serves a captured phpinfo() page (scenarios phpinfo, and
// phpinfo-linked at /tools/server-diag.php).
func (a *app) phpinfo(w http.ResponseWriter, _ *http.Request) {
	body, err := webFS.ReadFile("web/phpinfo.html")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.Header().Set("X-Powered-By", "PHP/5.0.4")
	_, _ = w.Write(body)
}
