package xenon

import (
	"bytes"
	"net/http"
)

// phpinfo serves a captured phpinfo() page (scenarios phpinfo, and
// phpinfo-linked at /tools/server-diag.php). Its links point at the script
// itself, as phpinfo() output does (PHP_SELF).
func (a *app) phpinfo(w http.ResponseWriter, r *http.Request) {
	body, err := webFS.ReadFile("web/phpinfo.html")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	body = bytes.ReplaceAll(body, []byte("/phpinfo.php"), []byte(r.URL.Path))
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.Header().Set("X-Powered-By", "PHP/5.0.4")
	_, _ = w.Write(body)
}
