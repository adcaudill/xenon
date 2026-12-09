package xenon

import (
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// A simulated Spring Expression Language evaluation: integer arithmetic
// (+ - *) and joining two string literals are computed; anything else is a
// SpEL parse or evaluation error. Nothing else runs.
var (
	spelArith  = regexp.MustCompile(`^\s*(\d{1,9})\s*([+*-])\s*(\d{1,9})\s*$`)
	spelConcat = regexp.MustCompile(`^\s*'([A-Za-z0-9]{1,64})'\s*\+\s*'([A-Za-z0-9]{1,64})'\s*$`)
)

func spelEval(expr string) (string, error) {
	if m := spelConcat.FindStringSubmatch(expr); m != nil {
		return m[1] + m[2], nil
	}
	if m := spelArith.FindStringSubmatch(expr); m != nil {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[3])
		switch m[2] {
		case "+":
			return strconv.Itoa(a + b), nil
		case "-":
			return strconv.Itoa(a - b), nil
		}
		return strconv.Itoa(a * b), nil
	}
	if n, err := strconv.Atoi(strings.TrimSpace(expr)); err == nil {
		return strconv.Itoa(n), nil
	}
	if strings.Count(expr, "'")%2 == 1 {
		return "", fmt.Errorf("org.springframework.expression.spel.SpelParseException: Expression [%s] @0: EL1046E: Cannot find terminating ' for string", expr)
	}
	return "", fmt.Errorf("org.springframework.expression.spel.SpelEvaluationException: EL1008E: Property or field '%s' cannot be found", expr)
}

const quoteForm = backLink + `
<h1>Shipping Quote%s</h1>
<form method="get" action="%s"><input name="weight" value="12"><button>Quote</button></form>
`

// elQuote passes the weight to parser.parseExpression(weight).getValue()
// and shows the result or the exception (scenario el-spel). Safe
// (el-spel-safe), the weight is parsed as a number.
func (a *app) elQuote(safe bool) http.HandlerFunc {
	path, title := "/quote", ""
	if safe {
		path, title = "/safe/quote", " (safe)"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		body := fmt.Sprintf(quoteForm, title, path)
		weight := r.URL.Query().Get("weight")
		if safe {
			if _, err := strconv.Atoi(weight); err != nil {
				render(w, http.StatusBadRequest, "Shipping Quote", body+alertError("Error:", "The weight must be a number."))
				return
			}
			render(w, http.StatusOK, "Shipping Quote", body+alertInfo("Weight:", html.EscapeString(weight)+" kg"))
			return
		}
		v, err := spelEval(weight)
		if err != nil {
			render(w, http.StatusInternalServerError, "Shipping Quote", body+"<pre>"+html.EscapeString(err.Error())+"</pre>")
			return
		}
		render(w, http.StatusOK, "Shipping Quote", body+alertInfo("Weight:", html.EscapeString(v)+" kg"))
	}
}
