package xenon

import (
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// The code injection scenarios simulate a language's eval with the input
// in it: they act on the few constructs of that language a scanner sends
// (an expression that reverses a string, expressions that evaluate to ""),
// and treat anything else that breaks the string literal as a syntax
// error. Nothing is evaluated.

func reverseString(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

var (
	phpCalcArith = regexp.MustCompile(`^\s*(\d{1,9})\s*([*+-])\s*(\d{1,9})\s*$`)
	phpStrrev    = regexp.MustCompile(`^strrev\('([A-Za-z0-9]{1,64})'\)$`)
	pyReverse    = regexp.MustCompile(`^'\+'([A-Za-z0-9]{1,64})'\[::-1\]\+'$`)
	jsReverse    = regexp.MustCompile(`^'\+Array\.from\('([A-Za-z0-9]{1,64})'\)\.reverse\(\)\.join\(''\)\+'$`)
)

// pyEmpty and jsEmpty are each language's expressions evaluating to "".
var (
	pyEmpty = map[string]bool{`'+(lambda:'')()+'`: true, `'+''.join(x for x in '')+'`: true}
	jsEmpty = map[string]bool{`'+(()=>'')()+'`: true, `'+[].map(x=>x).join('')+'`: true}
)

func calcBody(action, expr, result string) string {
	return backLink + `<h1>Calculator</h1>
<form method="get" action="` + action + `">
  <input type="text" name="expr" placeholder="6*7" />
  <button type="submit">Calculate</button>
</form>
<p>` + html.EscapeString(expr) + ` = <strong>` + result + `</strong></p>`
}

// toolsCalc simulates PHP's eval('return ' . $expr . ';') (scenario
// code-injection-php-calc).
func (a *app) toolsCalc(w http.ResponseWriter, r *http.Request) {
	expr := r.URL.Query().Get("expr")
	if expr == "" {
		expr = "6*7"
	}
	if m := phpStrrev.FindStringSubmatch(expr); m != nil {
		render(w, http.StatusOK, "Xenon Calculator", calcBody("/tools/calc", expr, html.EscapeString(reverseString(m[1]))))
		return
	}
	if res, ok := arith(expr); ok {
		render(w, http.StatusOK, "Xenon Calculator", calcBody("/tools/calc", expr, res))
		return
	}
	render(w, http.StatusOK, "Xenon Calculator", backLink+`<br />
<b>Parse error</b>:  syntax error, unexpected end of file in <b>/var/www/html/tools/calc.php(14) : eval()'d code</b> on line <b>1</b><br />`)
}

// safeToolsCalc parses arithmetic itself.
func (a *app) safeToolsCalc(w http.ResponseWriter, r *http.Request) {
	expr := r.URL.Query().Get("expr")
	if expr == "" {
		expr = "6*7"
	}
	res, ok := arith(expr)
	if !ok {
		res = "invalid expression"
	}
	render(w, http.StatusOK, "Xenon Calculator", calcBody("/safe/tools/calc", expr, res))
}

func arith(expr string) (string, bool) {
	m := phpCalcArith.FindStringSubmatch(expr)
	if m == nil {
		return "", false
	}
	x, _ := strconv.Atoi(m[1])
	y, _ := strconv.Atoi(m[3])
	switch m[2] {
	case "*":
		return strconv.Itoa(x * y), true
	case "+":
		return strconv.Itoa(x + y), true
	}
	return strconv.Itoa(x - y), true
}

// greeting simulates Python's eval("'Hello, " + name + "'") (scenario
// code-injection-python-greeting). Errors are a bare 500.
func (a *app) greeting(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	i := strings.IndexByte(name, '\'')
	if i < 0 {
		render(w, http.StatusOK, "Xenon Greeting", backLink+"<p>Hello, "+html.EscapeString(name)+"</p>")
		return
	}
	prefix, rest := name[:i], name[i:]
	switch m := pyReverse.FindStringSubmatch(rest); {
	case m != nil:
		render(w, http.StatusOK, "Xenon Greeting", backLink+"<p>Hello, "+html.EscapeString(prefix+reverseString(m[1]))+"</p>")
	case pyEmpty[rest]:
		render(w, http.StatusOK, "Xenon Greeting", backLink+"<p>Hello, "+html.EscapeString(prefix)+"</p>")
	default:
		render(w, http.StatusInternalServerError, "Xenon Greeting", backLink+"<p>Internal Server Error</p>")
	}
}

func (a *app) safeGreeting(w http.ResponseWriter, r *http.Request) {
	render(w, http.StatusOK, "Xenon Greeting", backLink+"<p>Hello, "+html.EscapeString(r.URL.Query().Get("name"))+"</p>")
}

// notesSave simulates Ruby's eval("title = '" + title + "'"): the result
// isn't shown, the SyntaxError's message is (scenario
// code-injection-ruby-errors).
func (a *app) notesSave(w http.ResponseWriter, r *http.Request) {
	title := r.URL.Query().Get("title")
	if strings.Count(title, "'")%2 == 1 {
		render(w, http.StatusInternalServerError, "Xenon Notes", backLink+"<p>Could not save: "+
			html.EscapeString("(eval at /app/notes.rb:12):1: syntax error found\n> 1 | title = '"+title+"'\n    |  ^ unterminated string meets end of file")+"</p>")
		return
	}
	render(w, http.StatusOK, "Xenon Notes", backLink+"<p>Saved.</p>")
}

func (a *app) safeNotesSave(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Xenon Notes", backLink+"<p>Saved.</p>")
}

// eventsLog simulates Node.js's vm.runInNewContext("event = '" + name +
// "'"): nothing is shown, any error is a 500 (scenario
// code-injection-node-blind).
func (a *app) eventsLog(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	ok := true
	if i := strings.IndexByte(name, '\''); i >= 0 {
		rest := name[i:]
		ok = jsEmpty[rest] || jsReverse.MatchString(rest)
	}
	if !ok {
		render(w, http.StatusInternalServerError, "Xenon Events", backLink+"<p>Something went wrong.</p>")
		return
	}
	render(w, http.StatusOK, "Xenon Events", backLink+"<p>Thanks.</p>")
}

func (a *app) safeEventsLog(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Xenon Events", backLink+"<p>Thanks.</p>")
}
