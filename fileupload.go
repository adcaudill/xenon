package xenon

import (
	"io"
	"mime/multipart"
	"net/http"
	"path"
	"regexp"
	"strings"
	"sync"
)

// The file upload scenarios store what is sent, in memory, and serve it.
// Nothing uploaded can do harm: a .php file "runs" only by losing PHP
// blocks that hold nothing but a comment (any other PHP is refused), and
// HTML or SVG is served as such only when its tags and attributes are a
// few inert ones (anything else is a download). At most maxStored files of
// maxFileSize bytes are kept.
const (
	maxStored   = 200
	maxFileSize = 4 << 10
)

type fileStore struct {
	mu    sync.Mutex
	files map[string][]byte
	order []string
}

func (s *fileStore) put(name string, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files == nil {
		s.files = map[string][]byte{}
	}
	if _, ok := s.files[name]; !ok {
		s.order = append(s.order, name)
	}
	s.files[name] = b
	for len(s.order) > maxStored {
		delete(s.files, s.order[0])
		s.order = s.order[1:]
	}
}

func (s *fileStore) get(name string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.files[name]
	return b, ok
}

var (
	photoStore  fileStore
	attachStore fileStore
)

// commentOnlyPHP is a PHP block holding only a comment.
var (
	commentOnlyPHP = regexp.MustCompile(`<\?php\s*/\*[^*]{0,200}\*/\s*\?>`)
	anyTag         = regexp.MustCompile(`<\s*/?\s*([!A-Za-z][A-Za-z0-9:-]*)([^>]*)>`)
	tagAttr        = regexp.MustCompile(`([A-Za-z:-]+)\s*=`)
	inertTags      = map[string]bool{"!doctype": true, "html": true, "head": true, "title": true, "body": true, "p": true, "svg": true, "text": true}
	inertAttrs     = map[string]bool{"xmlns": true, "width": true, "height": true}
)

// inertMarkup reports whether HTML or SVG uses only inert tags and
// attributes (no script, handlers, links, or embedded content).
func inertMarkup(b []byte) bool {
	for _, m := range anyTag.FindAllSubmatch(b, -1) {
		if !inertTags[strings.ToLower(string(m[1]))] {
			return false
		}
		for _, a := range tagAttr.FindAllSubmatch(m[2], -1) {
			if !inertAttrs[strings.ToLower(string(a[1]))] {
				return false
			}
		}
	}
	return true
}

// readUpload returns the uploaded file's name, its declared type, and its
// content, if it fits.
func readUpload(w http.ResponseWriter, r *http.Request, field string) (string, string, []byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseMultipartForm(64 << 10); err != nil { //nolint:gosec // the body is capped at 64KB just above
		return "", "", nil, false
	}
	f, h, err := r.FormFile(field)
	if err != nil {
		return "", "", nil, false
	}
	defer func(f multipart.File) { _ = f.Close() }(f)
	b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil || len(b) > maxFileSize {
		return "", "", nil, false
	}
	return path.Base(h.Filename), h.Header.Get("Content-Type"), b, true
}

func uploadFormBody(title, action, field, accept, msg string) string {
	return backLink + `<h1>` + title + `</h1>
<form method="post" action="` + action + `" enctype="multipart/form-data">
  <input type="text" name="caption" placeholder="Caption" />
  <input type="file" name="` + field + `" accept="` + accept + `" />
  <button type="submit">Upload</button>
</form>` + msg
}

// profilePhoto accepts any file whose declared type is an image, keeps its
// name, and serves it from /media/profile/ (scenario upload-type-check).
func (a *app) profilePhoto(w http.ResponseWriter, r *http.Request) {
	const title, action = "Profile Photo", "/profile/photo"
	if r.Method != http.MethodPost {
		render(w, http.StatusOK, "Xenon "+title, uploadFormBody(title, action, "photo", "image/*", ""))
		return
	}
	name, ctype, b, ok := readUpload(w, r, "photo")
	if !ok || !strings.HasPrefix(ctype, "image/") {
		render(w, http.StatusBadRequest, "Xenon "+title, uploadFormBody(title, action, "photo", "image/*", alertError("Rejected:", "images only.")))
		return
	}
	photoStore.put(name, b)
	render(w, http.StatusOK, "Xenon "+title, uploadFormBody(title, action, "photo", "image/*",
		`<p>Uploaded <a href="/media/profile/`+htmlEsc(name)+`">`+htmlEsc(name)+`</a></p>`))
}

// supportAttach refuses server page extensions but keeps HTML, serving it
// from /attachments/ (scenario upload-active-content).
var serverExt = regexp.MustCompile(`(?i)\.(ph|jsp|asp|shtml|cgi|pl)`)

func (a *app) supportAttach(w http.ResponseWriter, r *http.Request) {
	const title, action = "Support Attachment", "/support/attach"
	if r.Method != http.MethodPost {
		render(w, http.StatusOK, "Xenon "+title, uploadFormBody(title, action, "attachment", "", ""))
		return
	}
	name, _, b, ok := readUpload(w, r, "attachment")
	if !ok || serverExt.MatchString(name) {
		render(w, http.StatusBadRequest, "Xenon "+title, uploadFormBody(title, action, "attachment", "", alertError("Rejected:", "that type of file isn't allowed.")))
		return
	}
	attachStore.put(name, b)
	render(w, http.StatusOK, "Xenon "+title, uploadFormBody(title, action, "attachment", "",
		`<p>Attached <a href="/attachments/`+htmlEsc(name)+`">`+htmlEsc(name)+`</a></p>`))
}

// safeUpload keeps nothing where it's served: files wait for review (the
// safe twins).
func safeUpload(title, action, field, accept string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_, _, _, _ = readUpload(w, r, field)
			render(w, http.StatusOK, "Xenon "+title, uploadFormBody(title, action, field, accept, "<p>Thanks: it will appear once reviewed.</p>"))
			return
		}
		render(w, http.StatusOK, "Xenon "+title, uploadFormBody(title, action, field, accept, ""))
	}
}

// serveUpload serves a stored file: .php "runs" (comment-only blocks
// vanish; anything else is refused), inert HTML and SVG are served as such.
func serveUpload(store *fileStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		b, ok := store.get(name)
		if !ok {
			http.NotFound(w, r)
			return
		}
		lower := strings.ToLower(name)
		switch {
		case strings.HasSuffix(name, ".php"): // as Apache's \.php$ handler, case and all
			out := commentOnlyPHP.ReplaceAll(b, nil)
			if strings.Contains(string(out), "<?") {
				http.Error(w, "xenon runs no PHP but comments", http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			w.Header().Set("X-Powered-By", "PHP/8.3.14")
			_, _ = w.Write(out)
			return
		case (strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm")) && inertMarkup(b):
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		case strings.HasSuffix(lower, ".svg") && inertMarkup(b):
			w.Header().Set("Content-Type", "image/svg+xml")
		case strings.HasSuffix(lower, ".gif"):
			w.Header().Set("Content-Type", "image/gif")
		case strings.HasSuffix(lower, ".png"):
			w.Header().Set("Content-Type", "image/png")
		case strings.HasSuffix(lower, ".jpg"), strings.HasSuffix(lower, ".jpeg"):
			w.Header().Set("Content-Type", "image/jpeg")
		default:
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", "attachment")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(b)
	}
}

var htmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;")

func htmlEsc(s string) string { return htmlEscaper.Replace(s) }
