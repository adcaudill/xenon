package xenon

import (
	"io"
	"net/http"
	"strings"
	"sync"
)

// A shared folder that takes files with PUT (scenario put-writable), as a
// WebDAV share or nginx's dav_methods does; the safe twin refuses PUT.
// To keep it from being useful to anyone else, it holds at most 50 files
// of up to 4 KB, under /shared/ only, in memory, and serves them as plain
// text that browsers won't render or sniff.

const (
	maxSharedFiles = 50
	maxSharedBytes = 4 << 10
)

var sharedFiles = struct {
	sync.Mutex
	m map[string]string
}{m: map[string]string{"/shared/readme.txt": "Drop files for the team here.\n"}}

func (a *app) shared(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/safe")
		switch r.Method {
		case http.MethodPut, http.MethodDelete:
			if safe {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
				return
			}
			sharedFiles.Lock()
			defer sharedFiles.Unlock()
			if r.Method == http.MethodDelete {
				if _, ok := sharedFiles.m[name]; !ok || name == "/shared/readme.txt" {
					http.NotFound(w, r)
					return
				}
				delete(sharedFiles.m, name)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			b, err := io.ReadAll(io.LimitReader(r.Body, maxSharedBytes+1))
			if err != nil || len(b) > maxSharedBytes {
				http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
				return
			}
			if _, exists := sharedFiles.m[name]; !exists && len(sharedFiles.m) >= maxSharedFiles {
				http.Error(w, "Insufficient Storage", http.StatusInsufficientStorage)
				return
			}
			sharedFiles.m[name] = string(b)
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet, http.MethodHead:
			sharedFiles.Lock()
			body, ok := sharedFiles.m[name]
			sharedFiles.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
			_, _ = io.WriteString(w, body)
		default:
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		}
	}
}
