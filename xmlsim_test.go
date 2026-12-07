package xenon

import (
	"net/url"
	"testing"
)

func TestXMLSimulations(t *testing.T) {
	srv := newServer(t)
	q := func(path, k, v string) string { return path + "?" + url.Values{k: {v}}.Encode() }
	must(t, get(t, srv, q("/staff", "name", "alice' and count(/*)=1 and 'a'='a")), 200, "alice@xenon.test")
	mustNot(t, get(t, srv, q("/staff", "name", "alice' and count(/*)=2 and 'a'='a")), "alice@xenon.test")
	must(t, get(t, srv, q("/staff", "name", "alice'")), 500, "XPathExpressionException")
	must(t, get(t, srv, q("/safe/staff", "name", "alice'")), 200, "No such person")
	must(t, get(t, srv, q("/notes", "note", `x<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" parse="text" href="file:///etc/passwd"/>`)), 200, "root:x:0:0:")
	must(t, get(t, srv, q("/notes", "note", "x&#121;&#119;ab")), 200, "xywab")
	must(t, get(t, srv, q("/notes", "note", "x</yw>")), 500, "SAXParseException")
	mustNot(t, get(t, srv, q("/safe/notes", "note", "x&#121;&#119;ab")), "xywab")
	must(t, get(t, srv, q("/card-preview", "greeting", `Hi<xsl:value-of select="1234*5678"/>`)), 200, "Hi7006652")
	mustNot(t, get(t, srv, q("/safe/card-preview", "greeting", `Hi<xsl:value-of select="1234*5678"/>`)), "7006652")
}
