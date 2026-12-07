package xenon

import (
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Simulated XML processing: an XPath query, an XML document parsed with
// XInclude, and an XSLT stylesheet, each built by concatenating input.
// Nothing is parsed or executed; the responses are what a vulnerable
// processor returns for the payloads scanners send.

var staff = map[string]string{"alice": "alice@xenon.test", "bob": "bob@xenon.test"}

var (
	// "' and count(/*)=N and 'a'='a" after a name: XPath's predicate.
	xpathCount = regexp.MustCompile(`^(\w+)' and count\(/\*\)=(\d+) and 'a'='a$`)
	xinclude   = regexp.MustCompile(`<xi:include [^>]*href="file:///etc/passwd"[^>]*/>`)
	xslProduct = regexp.MustCompile(`<xsl:value-of select="(\d{1,6})\*(\d{1,6})"/>`)
	xslVendor  = regexp.MustCompile(`<xsl:value-of select="system-property\('xsl:vendor'\)"/>`)
	charRef    = regexp.MustCompile(`&#(\d{1,6});`)
	cdata      = regexp.MustCompile(`<!\[CDATA\[(.*?)\]\]>`)
)

const staffForm = backLink + `
<h1>Staff Directory%s</h1>
<form method="get" action="%s"><input name="name" value="alice"><button>Find</button></form>
`

// xpathStaff simulates //user[name='<name>']/email (scenario xpath-staff):
// an odd quote is XPath's error, and count(/*)=1 (one root) holds. Safe
// (xpath-staff-safe), the name is a variable.
func (a *app) xpathStaff(safe bool) http.HandlerFunc {
	path, title := "/staff", ""
	if safe {
		path, title = "/safe/staff", " (safe)"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		body := fmt.Sprintf(staffForm, title, path)
		name := r.URL.Query().Get("name")
		email, ok := staff[name]
		if !safe {
			if m := xpathCount.FindStringSubmatch(name); m != nil {
				email, ok = staff[m[1]]
				ok = ok && m[2] == "1"
			} else if strings.Count(name, "'")%2 == 1 {
				render(w, http.StatusInternalServerError, "Staff Directory", body+
					"<pre>javax.xml.xpath.XPathExpressionException: javax.xml.transform.TransformerException: misquoted literal... expected single quote!</pre>")
				return
			}
		}
		if !ok {
			render(w, http.StatusOK, "Staff Directory", body+alertError("Not found:", "No such person."))
			return
		}
		render(w, http.StatusOK, "Staff Directory", body+alertInfo("Email:", html.EscapeString(email)))
	}
}

const notesForm = backLink + `
<h1>Order Notes%s</h1>
<form method="get" action="%s"><input name="note" value="leave at door"><button>Save</button></form>
`

// xincludeNotes simulates a note concatenated into <order><note>...</note>,
// parsed with XInclude (scenario xinclude-notes): an include of
// /etc/passwd is replaced by the (simulated) file, character references and
// CDATA are decoded, and a stray closing tag is a parse error. Safe
// (xinclude-notes-safe), the note is escaped.
func (a *app) xincludeNotes(safe bool) http.HandlerFunc {
	path, title := "/notes", ""
	if safe {
		path, title = "/safe/notes", " (safe)"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		body := fmt.Sprintf(notesForm, title, path)
		note := r.URL.Query().Get("note")
		if !safe {
			if regexp.MustCompile(`</\w+>`).MatchString(note) {
				render(w, http.StatusInternalServerError, "Order Notes", body+
					"<pre>org.xml.sax.SAXParseException: The element type \"note\" must be terminated by the matching end-tag \"&lt;/note&gt;\".</pre>")
				return
			}
			note = xinclude.ReplaceAllString(note, passwd)
			note = cdata.ReplaceAllString(note, "$1")
			note = charRef.ReplaceAllStringFunc(note, func(m string) string {
				n, err := strconv.ParseInt(m[2:len(m)-1], 10, 32)
				if err != nil {
					return m
				}
				return string(rune(n))
			})
		}
		render(w, http.StatusOK, "Order Notes", body+alertInfo("Saved:", "<pre>"+html.EscapeString(note)+"</pre>"))
	}
}

const cardForm = backLink + `
<h1>Greeting Card%s</h1>
<form method="get" action="%s"><input name="greeting" value="Happy birthday"><button>Preview</button></form>
`

// xsltCard simulates a greeting concatenated into an XSLT template
// (scenario xslt-card): xsl:value-of of a product, and of xsl:vendor, are
// evaluated. Safe (xslt-card-safe), the greeting is escaped.
func (a *app) xsltCard(safe bool) http.HandlerFunc {
	path, title := "/card-preview", ""
	if safe {
		path, title = "/safe/card-preview", " (safe)"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		body := fmt.Sprintf(cardForm, title, path)
		g := r.URL.Query().Get("greeting")
		if !safe {
			g = xslProduct.ReplaceAllStringFunc(g, func(m string) string {
				p := xslProduct.FindStringSubmatch(m)
				x, _ := strconv.Atoi(p[1])
				y, _ := strconv.Atoi(p[2])
				return strconv.Itoa(x * y)
			})
			g = xslVendor.ReplaceAllString(g, "libxslt")
		}
		render(w, http.StatusOK, "Greeting Card", body+alertInfo("Preview:", html.EscapeString(g)))
	}
}
