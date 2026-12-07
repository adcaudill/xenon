package xenon

import (
	"net/http"
	"strings"
)

// nginx's alias traversal ("off-by-slash"), simulated. /brochures/ is
// served from a directory with location /brochures { alias /srv/site/files/; }
// (no trailing slash on the location), so /brochures../ is
// /srv/site/files/../: the site's directory, with its (fake) .env
// (scenario nginx-alias-traversal). The safe twin's location has the
// slash: /safe/brochures../ is just a path that doesn't exist.

var aliasFiles = map[string]string{ //nolint:gosec // fake credentials are the scenario
	"/files/brochure.txt": "Xenon product brochure\n",
	"/.env":               "DATABASE_URL=postgres://xenon:xenon-fake-2222@db/xenon\n",
}

// aliasServe resolves rest under dir ("/files" or "/"), as nginx joins an
// alias and the rest of the request path, and serves the file.
func aliasServe(w http.ResponseWriter, r *http.Request, rest string) {
	target, ok := resolve(rest)
	body, found := aliasFiles[target]
	if !ok || !found {
		w.Header().Set("Server", "nginx")
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Server", "nginx")
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(body))
}

func (a *app) brochures(safe bool) http.HandlerFunc {
	prefix := "/brochures"
	if safe {
		prefix = "/safe/brochures"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case strings.HasPrefix(p, prefix+"/"):
			aliasServe(w, r, "/files/"+strings.TrimPrefix(p, prefix+"/"))
		case !safe && strings.HasPrefix(p, prefix):
			// location /brochures matches "/brochures." and "/brochures..":
			// the alias /srv/site/files/ gets the rest of the path.
			aliasServe(w, r, "/files/"+strings.TrimPrefix(p, prefix))
		default:
			w.Header().Set("Server", "nginx")
			http.NotFound(w, r)
		}
	}
}
