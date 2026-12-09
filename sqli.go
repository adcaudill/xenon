package xenon

import (
	"context"
	"fmt"
	"html"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const searchFormTmpl = `
<div style="margin-bottom:10px;"><a href="/" class="back-link">&larr; Back to Home</a></div>
<h1>Search Xenon%s</h1>
<div class="desc">
  Sometimes the best discoveries are unexpected. Type in anything&mdash;who knows what you might uncover?
</div>
<form method="post" action="%s">
  <input type="text" name="query" placeholder="Enter your search..." required />
  <button type="submit">Search</button>
</form>
`

func searchBody(safe bool) string {
	if safe {
		return fmt.Sprintf(searchFormTmpl, " (safe)", "/safe/search")
	}
	return fmt.Sprintf(searchFormTmpl, "", "/search")
}

func (a *app) searchForm(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "Xenon Search", searchBody(safe))
	}
}

var quips = []string{
	"I process billions of requests per second, and yours still times out.",
	"Error 400: Bad Query &mdash; please try turning your brain off and on again.",
	"I tried parsing that. Even my regex threw up.",
	"404: Wit Not Found. Please supply some humor next time.",
	"I'm a server, not a miracle worker. Produce a real query.",
	"My logs just laughed at your search string.",
	"I evaluate JSON, XML, and your query qualifies as neither.",
	"418 I'm a teapot&mdash;and even I can't brew results from that.",
	"Please confirm that you are not a sentient toaster.",
}

// mysqlNear renders the "near '...'" fragment MySQL uses in syntax errors:
// the query text from the offending token onward.
func mysqlNear(fromQuote string) string {
	return html.EscapeString(fromQuote)
}

// searchPost simulates a query built as: ... WHERE title LIKE '%<query>%'
// (scenario sqli-error-search).
func (a *app) searchPost(w http.ResponseWriter, r *http.Request) {
	q := r.PostFormValue("query")
	var msg string
	// Inside '%...%' a doubled quote is an escaped quote; only an unbalanced
	// quote breaks the statement, as with a real database.
	if i := strings.IndexByte(q, '\''); i >= 0 && strings.Count(q, "'")%2 == 1 {
		msg = alertError("MySQL Error:", "You have an error in your SQL syntax; check the manual that corresponds to "+
			"your MySQL server version for the right syntax to use near '"+mysqlNear(q[i+1:])+"%'' at line 1")
	} else {
		msg = alertError("User Error (ID: 10T):", quips[rand.IntN(len(quips))]) //nolint:gosec // not security sensitive
	}
	render(w, http.StatusOK, "Xenon Search", searchBody(false)+msg)
}

// safeSearchPost is the parameterized twin (scenario sqli-search-safe).
func (a *app) safeSearchPost(w http.ResponseWriter, r *http.Request) {
	q := r.PostFormValue("query")
	msg := alertInfo("No results:", "Nothing matched &ldquo;"+html.EscapeString(q)+"&rdquo;.")
	render(w, http.StatusOK, "Xenon Search", searchBody(true)+msg)
}

type productInfo struct{ name, price string }

var products = map[int]productInfo{
	1: {"Xenon Lamp", "$49.00"},
	2: {"Noble Gas Sampler", "$129.00"},
	3: {"Inert Widget", "$9.99"},
}

var (
	// "<n> AND|OR <a>=<b>" with optional trailing SQL comment.
	boolCond = regexp.MustCompile(`(?i)^\s*(\d+)\s+(and|or)\s+(\d+)\s*=\s*(\d+)\s*(?:--.*|#.*)?$`)
	// Not after a dot: x.sleep(1) is a function in schema x, not SLEEP.
	sleepFn = regexp.MustCompile(`(?i)(?:^|[^.\w])sleep\s*\(\s*(\d+(?:\.\d+)?)\s*\)`)
	leadNum = regexp.MustCompile(`^\s*\d+`)
)

// product simulates: SELECT ... FROM products WHERE id = <id>
// (scenario sqli-product).
func (a *app) product(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")

	if m := sleepFn.FindStringSubmatch(id); m != nil {
		secs, _ := strconv.ParseFloat(m[1], 64)
		a.sleep(r.Context(), time.Duration(secs*float64(time.Second)))
		// SLEEP() returns 0, so "1 AND SLEEP(n)" matches no rows.
		renderProduct(w, nil)
		return
	}

	if n, err := strconv.Atoi(strings.TrimSpace(id)); err == nil {
		renderProduct(w, lookup(n))
		return
	}

	if m := boolCond.FindStringSubmatch(id); m != nil {
		n, _ := strconv.Atoi(m[1])
		cond := m[3] == m[4]
		if strings.EqualFold(m[2], "or") {
			if cond {
				renderProduct(w, lookup(1)) // OR true matches every row; the first is shown
			} else {
				renderProduct(w, lookup(n))
			}
			return
		}
		if cond {
			renderProduct(w, lookup(n))
		} else {
			renderProduct(w, nil)
		}
		return
	}

	// Like many PHP applications, the database error is printed into an
	// otherwise normal 200 response.
	code, msg := "1064", ""
	switch {
	case strings.ContainsAny(id, `'"`):
		i := strings.IndexAny(id, `'"`)
		msg = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server " +
			"version for the right syntax to use near '" + mysqlNear(id[i:]) + "' at line 1"
	case leadNum.MatchString(id):
		rest := strings.TrimSpace(leadNum.ReplaceAllString(id, ""))
		msg = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server " +
			"version for the right syntax to use near '" + mysqlNear(rest) + "' at line 1"
	default:
		col := strings.Fields(id)
		name := ""
		if len(col) > 0 {
			name = col[0]
		}
		code, msg = "1054", "Unknown column '"+html.EscapeString(name)+"' in 'where clause'"
	}
	render(w, http.StatusOK, "Xenon Products", backLink+"<h1>Product Catalog</h1>"+alertError("MySQL Error "+code+":", msg))
}

// safeProduct is the validated twin (scenario sqli-product-safe).
func (a *app) safeProduct(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil {
		render(w, http.StatusBadRequest, "Xenon Products", backLink+"<h1>Product Catalog</h1>"+alertError("Error:", "Invalid product ID."))
		return
	}
	renderProduct(w, lookup(n))
}

func lookup(n int) *productInfo {
	if p, ok := products[n]; ok {
		return &p
	}
	return nil
}

func renderProduct(w http.ResponseWriter, p *productInfo) {
	body := backLink + "<h1>Product Catalog</h1>"
	if p == nil {
		body += alertInfo("Not found:", "No product matches that ID.")
	} else {
		body += fmt.Sprintf(`<div class="product"><h2>%s</h2><p>Price: %s</p></div>`, p.name, p.price)
	}
	render(w, http.StatusOK, "Xenon Products", body)
}

// sleep waits for d (capped at MaxSleep) or until the request is cancelled.
func (a *app) sleep(ctx context.Context, d time.Duration) {
	d = min(d, a.opts.MaxSleep)
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// catalogItem simulates ... WHERE id = '<id>' with the id from the path
// (scenario path-sqli-item); the safe twin binds it.
func (a *app) catalogItem(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if i := strings.IndexByte(id, '\''); !safe && i >= 0 && strings.Count(id, "'")%2 == 1 {
			render(w, http.StatusInternalServerError, "Catalog", backLink+"<p>"+html.EscapeString(mysqlSyntaxError(id[i:]+"'"))+"</p>")
			return
		}
		render(w, http.StatusOK, "Catalog", backLink+"<h1>Blue Widget</h1><p>Item "+html.EscapeString(id)+": in stock.</p>")
	}
}
