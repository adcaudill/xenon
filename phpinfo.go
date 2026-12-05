package xenon

import (
	"bytes"
	"net/http"
)

// phpinfo serves a captured phpinfo() page at self (scenarios phpinfo, and
// phpinfo-linked at /tools/server-diag.php). Its links point at the script
// itself, as phpinfo() output does (PHP_SELF).
func (a *app) phpinfo(self string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { a.servePHPInfo(w, self) }
}

func (a *app) servePHPInfo(w http.ResponseWriter, self string) {
	body, err := webFS.ReadFile("web/phpinfo.html")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	body = bytes.ReplaceAll(body, []byte("/phpinfo.php"), []byte(self))
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.Header().Set("X-Powered-By", "PHP/5.0.4")
	_, _ = w.Write(body)
}
