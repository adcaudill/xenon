package xenon

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// The partner GraphQL API: introspection is off, but the server is
// otherwise configured as GraphQL Yoga and express-graphql are by default,
// or nearly: errors suggest field names (scenario graphql-suggestions),
// GraphiQL is served (graphql-ide), operations can be batched
// (graphql-batching), and operations are accepted from form posts, so a
// mutation can be sent cross-site (graphql-csrf). The safe twin turns each
// off, as Apollo Server's production defaults with
// hideSchemaDetailsFromClientErrors do. Nothing here changes anything: the
// only mutation, addReview, is refused, and mutation { __typename } runs
// no resolver.

// partnerFields are the partner API's query fields.
var partnerFields = []string{"partner", "accounts", "invoices"}

var gqlSelection = regexp.MustCompile(`(?:(\w+)\s*:\s*)?\b(__typename|[A-Za-z_]\w*)`)

// graphiQLPage stands in for GraphiQL's page (which loads its bundle from
// a CDN).
const graphiQLPage = `<!doctype html>
<html><head><title>GraphiQL</title></head>
<body><div id="graphiql">Loading...</div></body></html>`

// partnerRun answers one operation.
func partnerRun(query string, safe bool) map[string]any {
	q := strings.TrimSpace(query)
	if strings.Contains(q, "__schema") || strings.Contains(q, "__type(") {
		return map[string]any{"errors": []any{map[string]string{
			"message": "GraphQL introspection is not allowed, but the query contained __schema or __type."}}}
	}
	root, body := "Query", q
	if strings.HasPrefix(q, "mutation") {
		root = "Mutation"
	}
	if i := strings.IndexByte(q, '{'); i >= 0 {
		body = strings.TrimSuffix(strings.TrimSpace(q[i+1:]), "}")
	}
	data := map[string]any{}
	var errs []any
	for _, m := range gqlSelection.FindAllStringSubmatch(body, -1) {
		alias, field := m[1], m[2]
		if alias == "" {
			alias = field
		}
		switch {
		case field == "__typename":
			data[alias] = root
		case root == "Mutation":
			errs = append(errs, map[string]string{"message": "Mutations are disabled for partners."})
		case contains(partnerFields, field):
			data[alias] = nil
		default:
			msg := `Cannot query field "` + field + `" on type "Query".`
			if s := suggest(field); s != "" && !safe {
				msg += " Did you mean " + s + "?"
			}
			errs = append(errs, map[string]string{"message": msg})
		}
	}
	if len(errs) > 0 {
		return map[string]any{"errors": errs}
	}
	return map[string]any{"data": data}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// suggest names the partner fields that start like field, as graphql-js's
// "Did you mean" does for close names.
func suggest(field string) string {
	var out []string
	for _, f := range partnerFields {
		if len(field) >= 4 && (strings.HasPrefix(f, field[:4]) || strings.HasPrefix(field, f)) {
			out = append(out, `"`+f+`"`)
		}
	}
	return strings.Join(out, " or ")
}

func (a *app) partnerGraphQL(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Query().Get("query") == "" {
			if !safe && strings.Contains(r.Header.Get("Accept"), "text/html") {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = io.WriteString(w, graphiQLPage)
				return
			}
			gqlErrors(w, http.StatusBadRequest, "Must provide query string.")
			return
		}
		ct := r.Header.Get("Content-Type")
		var query string
		var batch []gqlRequest
		switch {
		case r.Method == http.MethodGet:
			query = r.URL.Query().Get("query")
			if strings.HasPrefix(strings.TrimSpace(query), "mutation") {
				gqlErrors(w, http.StatusMethodNotAllowed, "Can only perform a mutation operation from a POST request.")
				return
			}
		case strings.HasPrefix(ct, "application/json"):
			b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
			if json.Unmarshal(b, &batch) != nil {
				var one gqlRequest
				if json.Unmarshal(b, &one) != nil {
					gqlErrors(w, http.StatusBadRequest, "POST body sent invalid JSON.")
					return
				}
				query, batch = one.Query, nil
			} else if safe {
				gqlErrors(w, http.StatusBadRequest, "Operation batching disabled.")
				return
			}
		case strings.HasPrefix(ct, "application/x-www-form-urlencoded") && !safe:
			_ = r.ParseForm()
			query = r.PostForm.Get("query")
		default:
			gqlErrors(w, http.StatusUnsupportedMediaType, "Only application/json requests are accepted.")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		var out any
		if batch != nil {
			var rs []any
			for _, op := range batch {
				rs = append(rs, partnerRun(op.Query, safe))
			}
			out = rs
		} else {
			if query == "" {
				gqlErrors(w, http.StatusBadRequest, "Must provide query string.")
				return
			}
			out = partnerRun(query, safe)
		}
		b, _ := json.Marshal(out)
		_, _ = w.Write(b)
	}
}
