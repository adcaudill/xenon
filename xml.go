package xenon

import (
	"encoding/xml"
	"html"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// XML bodies (scenarios xxe-stock-import, xxe-content-type,
// api-sqli-openapi-xml) and multipart forms (multipart-sqli). The "XML
// parser with external entities" is simulated: an entity naming
// file:///etc/passwd expands to the fake passwd file, and nothing is read
// from the disk or the network.

var (
	xmlEntityDecl = regexp.MustCompile(`<!ENTITY\s+([\w.-]+)\s+SYSTEM\s+["']([^"']+)["']\s*>`)
	xmlDoctype    = regexp.MustCompile(`(?s)<!DOCTYPE.*?(?:\]\s*>|>)`)
)

// expandEntities resolves external entities as a parser with them enabled
// would: file:///etc/passwd is the fake passwd file, anything else empty.
func expandEntities(doc string) string {
	for _, m := range xmlEntityDecl.FindAllStringSubmatch(doc, -1) {
		v := ""
		if m[2] == "file:///etc/passwd" {
			v = html.EscapeString(fakePasswd)
		}
		doc = strings.ReplaceAll(doc, "&"+m[1]+";", v)
	}
	return xmlDoctype.ReplaceAllString(doc, "")
}

func readXML(w http.ResponseWriter, r *http.Request, v any, entities bool) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		return false
	}
	doc := string(b)
	if strings.Contains(doc, "<!DOCTYPE") {
		if !entities {
			http.Error(w, "DOCTYPE is not allowed", http.StatusBadRequest)
			return false
		}
		doc = expandEntities(doc)
	}
	if err := xml.Unmarshal([]byte(doc), v); err != nil {
		http.Error(w, "invalid XML", http.StatusBadRequest)
		return false
	}
	return true
}

type stockImport struct {
	SKU      string `xml:"sku"`
	Quantity string `xml:"quantity"`
}

// stockImport takes XML (scenarios xxe-stock-import, with external entities,
// and api-sqli-openapi-xml: the sku is quoted into SQL).
func (a *app) stockImport(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var s stockImport
		if !readXML(w, r, &s, !safe) {
			return
		}
		if i := strings.IndexByte(s.SKU, '\''); !safe && i >= 0 && strings.Count(s.SKU, "'")%2 == 1 {
			http.Error(w, mysqlSyntaxError(s.SKU[i:]+"'"), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte("Imported "+s.Quantity+" of "+s.SKU))
		_, _ = w.Write([]byte("<result>" + b.String() + "</result>"))
	}
}

// orderSearchXML is the order search's XML form, which the endpoint also
// accepts, with external entities (scenario xxe-content-type).
func orderSearchXML(w http.ResponseWriter, r *http.Request) {
	var s struct {
		Email string `xml:"customer>email"`
	}
	if !readXML(w, r, &s, true) {
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte("No orders for "+s.Email))
	_, _ = w.Write([]byte("<result>" + b.String() + "</result>"))
}

func (a *app) profileForm(safe bool) http.HandlerFunc {
	action := "/profile/edit"
	if safe {
		action = "/safe/profile/edit"
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "Edit Profile", backLink+`<h1>Edit profile</h1>
<form method="post" action="`+action+`" enctype="multipart/form-data">
<input name="display_name" value="Ann"> <input type="file" name="avatar"> <button>Save</button></form>`)
	}
}

// profilePost takes only multipart bodies, and quotes the display name into
// SQL (scenario multipart-sqli); the safe twin binds it.
func (a *app) profilePost(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseMultipartForm(1 << 20); err != nil { //nolint:gosec // the body is bounded by MaxBytesReader
			render(w, http.StatusUnsupportedMediaType, "Edit Profile", backLink+"<p>Send the form as multipart/form-data.</p>")
			return
		}
		name := r.FormValue("display_name")
		if i := strings.IndexByte(name, '\''); !safe && i >= 0 && strings.Count(name, "'")%2 == 1 {
			render(w, http.StatusInternalServerError, "Edit Profile", backLink+"<p>"+html.EscapeString(mysqlSyntaxError(name[i:]+"'"))+"</p>")
			return
		}
		files := 0
		if r.MultipartForm != nil {
			files = len(r.MultipartForm.File["avatar"])
		}
		render(w, http.StatusOK, "Edit Profile", backLink+"<p>Saved "+html.EscapeString(name)+" ("+strconv.Itoa(files)+" file).</p>")
	}
}
