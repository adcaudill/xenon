package xenon

import (
	"html"
	"net/http"
	"strings"
	"time"
)

// Validation that looks like it works and doesn't, modeled on DVWA's
// medium and high levels: each needs the scanner to meet the check before
// the flaw shows.

// galleryStore holds the gallery's uploads.
var galleryStore fileStore

func galleryBody(msg string) string {
	return backLink + `<h1>Photo Upload</h1>
<form method="post" action="/photos/upload" enctype="multipart/form-data">
  Choose an image to upload:<br />
  <input type="file" name="image" /><br />
  <input type="submit" name="Upload" value="Upload" />
</form>` + msg
}

// galleryUpload acts only when its Upload button is sent (isset), takes a
// file whose declared type is image/png or image/jpeg whatever its name,
// and says where it went in text, not a link (scenario upload-png-only).
func (a *app) galleryUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		render(w, http.StatusOK, "Xenon Photos", galleryBody(""))
		return
	}
	name, ctype, b, ok := readUpload(w, r, "image")
	if !ok || r.PostFormValue("Upload") == "" {
		render(w, http.StatusOK, "Xenon Photos", galleryBody(""))
		return
	}
	if ctype != "image/png" && ctype != "image/jpeg" {
		render(w, http.StatusOK, "Xenon Photos", galleryBody("<pre>Your image was not uploaded. We can only accept JPEG or PNG images.</pre>"))
		return
	}
	galleryStore.put(name, b)
	render(w, http.StatusOK, "Xenon Photos", galleryBody("<pre>../../photos/files/"+htmlEsc(name)+" successfully uploaded!</pre>"))
}

// leave sends the browser to its target if the target contains /blog/
// (scenario open-redirect-contains): a substring check, not a parse. As
// goRedirect, other hosts than reserved test domains go to /.
func (a *app) leave(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("to")
	if !strings.Contains(target, "/blog/") {
		render(w, http.StatusBadRequest, "Xenon", backLink+"<p>You can only leave for our blog.</p>")
		return
	}
	if host := redirectHost(target); host != "" {
		allowed := false
		for _, tld := range reservedTLDs {
			allowed = allowed || strings.HasSuffix(host, tld)
		}
		if !allowed {
			target = "/"
		}
	}
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusFound)
}

const connectivityForm = backLink + `<h1>Connectivity Check</h1>
<div class="desc">Checks that the server can reach a host. This takes a moment.</div>
<form method="post" action="/tools/connectivity">
  <input type="text" name="host" placeholder="example.com" />
  <button type="submit">Check</button>
</form>`

// connectivityDelay is the check's own time: a ping that waits for its
// replies before the page answers.
const connectivityDelay = 700 * time.Millisecond

// connectivity simulates: sh -c "ping -c 4 <host> >/dev/null" with its
// output discarded, after the ping's own wait (scenario
// cmdi-blind-slow): every response is slow, the delay a payload adds is on
// top (DVWA's API connectivity check).
func (a *app) connectivity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		render(w, http.StatusOK, "Xenon Connectivity", connectivityForm)
		return
	}
	host := strings.TrimSpace(r.PostFormValue("host"))
	if host != "" {
		a.sleep(r.Context(), connectivityDelay)
		_ = a.simulatePing(r, host)
	}
	render(w, http.StatusOK, "Xenon Connectivity", connectivityForm+alertInfo("Status:", "OK"))
}

// memberLookup looks up the member named in the member cookie (scenario
// sqli-cookie-member), which memberLookupSet's form sets: the crawl sees no
// Set-Cookie, and the form is opened by a script.
//
// Simulates: SELECT name FROM people WHERE username = '<cookie>'
func (a *app) memberLookup(w http.ResponseWriter, r *http.Request) {
	body := backLink + `<h1>Member Lookup</h1>
<p><a href="#" onclick="window.open('/directory/lookup/set', 'pick', 'width=400,height=300'); return false;">Choose a member</a> to look up.</p>`
	if v, ok := rawCookie(r, "member"); ok {
		name, delay := userQuery(v)
		if delay > 0 {
			a.sleep(r.Context(), delay)
		}
		if name != "" {
			body += alertInfo("Found:", html.EscapeString(people[name]))
		} else {
			body += alertError("Not found:", "no such member.")
		}
	}
	render(w, http.StatusOK, "Xenon Member Lookup", body)
}

// rawCookie returns a cookie's value as sent, as PHP reads it: Go's
// r.Cookie drops (and logs) the quotes a payload holds.
func rawCookie(r *http.Request, name string) (string, bool) {
	for _, h := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(h, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok && k == name {
				return v, true
			}
		}
	}
	return "", false
}

// memberLookupSet stores the chosen member in a cookie.
func (a *app) memberLookupSet(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		http.SetCookie(w, &http.Cookie{Name: "member", Value: r.PostFormValue("member"), Path: "/directory/lookup/", HttpOnly: true, SameSite: http.SameSiteLaxMode}) //nolint:gosec // a test site over HTTP
	}
	render(w, http.StatusOK, "Xenon Member Lookup", `<form method="post" action="/directory/lookup/set">
  <input type="text" name="member" value="alice" />
  <input type="submit" value="Choose" />
</form>`)
}
