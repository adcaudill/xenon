package xenon

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
)

// Lessons in the style of OWASP WebGoat: endpoints that answer JSON a page
// writes into itself, Java's errors, and a token that's deserialized.

func goatJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

const goatPage = backLink + `<h1>Lessons</h1>
<p><a href="%[1]s/charge?card=4111111111111111">Charge a card</a></p>
<p><a href="%[1]s/employees?last_name=Smith">Find an employee</a></p>
<p><a href="%[1]s/task">Submit a token</a></p>`

const goatTaskForm = backLink + `<h1>Submit a token</h1>
<form method="post" action="%s"><label>Token <input name="token"></label><button type="submit">Submit</button></form>`

func goatLessons(prefix string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "Xenon Lessons", fmt.Sprintf(goatPage, prefix))
	}
}

// goatCharge answers with HTML its page writes as HTML, the card number
// in it unescaped (scenario goat-json-html-xss: WebGoat's reflected XSS
// lesson); the safe twin escapes it.
func goatCharge(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		card := r.URL.Query().Get("card")
		if safe {
			card = html.EscapeString(card)
		}
		goatJSON(w, map[string]any{"lessonCompleted": false, "feedback": "Try again.",
			"output": "Thank you for shopping.<br />We have charged credit card: " + card + "<hr />"})
	}
}

// goatEmployees simulates SELECT * FROM employees WHERE last_name =
// '<last_name>' on HSQLDB, showing its errors in the JSON answer (scenario
// goat-hsqldb-sqli: WebGoat's SQL injection lessons).
func goatEmployees(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("last_name")
		if !safe && strings.Count(name, "'")%2 == 1 {
			goatJSON(w, map[string]any{"lessonCompleted": false,
				"output": "malformed string: '" + html.EscapeString(name) + "'<br> Your query was: SELECT * FROM employees"})
			return
		}
		goatJSON(w, map[string]any{"lessonCompleted": false, "output": "No employees found."})
	}
}

// javaStream reports a base64 value that is a Java serialization stream,
// and one whose stream names a class: what ObjectInputStream reads.
func javaStream(v string) (stream, object bool) {
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(b) < 4 || b[0] != 0xac || b[1] != 0xed {
		return false, false
	}
	return true, b[4] == 0x73 && bytes.Contains(b, []byte("java.lang."))
}

// goatTask deserializes the token (scenario goat-java-deserialization:
// WebGoat's insecure deserialization lesson): an object it reads is "not
// the expected object", anything else a broken stream. The safe twin only
// looks at the stream's first bytes, and deserializes nothing.
func goatTask(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			render(w, http.StatusOK, "Xenon Lessons", fmt.Sprintf(goatTaskForm, r.URL.Path))
			return
		}
		stream, object := javaStream(r.PostFormValue("token"))
		switch {
		case safe && stream:
			goatJSON(w, map[string]any{"feedback": "Serialized objects aren't accepted."})
		case !safe && object:
			goatJSON(w, map[string]any{"feedback": "That is not the VulnerableTaskHolder object."})
		default:
			goatJSON(w, map[string]any{"feedback": "The serialization id does not match."})
		}
	}
}
