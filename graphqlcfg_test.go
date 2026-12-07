package xenon

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestPartnerGraphQL(t *testing.T) {
	srv := newServer(t)
	do := func(method, path, ct, body string, h ...string) result {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		for i := 0; i+1 < len(h); i += 2 {
			req.Header.Set(h[i], h[i+1])
		}
		start := time.Now()
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return read(t, resp, start)
	}
	const js = "application/json"
	for _, p := range []string{"/partner/graphql", "/safe/partner/graphql"} {
		safe := strings.HasPrefix(p, "/safe")
		must(t, do("POST", p, js, `{"query":"{ __schema { queryType { name } } }"}`), 200, "introspection is not allowed")
		r := do("POST", p, js, `{"query":"query { userx accountx }"}`)
		if strings.Contains(r.body, `Did you mean \"accounts\"`) == safe {
			t.Errorf("%s suggestions: %s", p, r.body)
		}
		r = do("GET", p, "", "", "Accept", "text/html")
		if strings.Contains(r.body, "graphiql") == safe {
			t.Errorf("%s GraphiQL: %d %s", p, r.status, r.body)
		}
		r = do("POST", p, js, `[{"query":"{ __typename }"},{"query":"{ __typename }"}]`)
		if strings.HasPrefix(r.body, `[{"data":{"__typename":"Query"}}`) == safe {
			t.Errorf("%s batching: %s", p, r.body)
		}
		r = do("POST", p, "application/x-www-form-urlencoded", url.Values{"query": {"mutation { __typename }"}}.Encode())
		if strings.Contains(r.body, `"__typename":"Mutation"`) == safe {
			t.Errorf("%s form post: %s", p, r.body)
		}
		must(t, do("POST", p, js, `{"query":"mutation { addReview(productId: 1, text: \"x\") }"}`), 200, "Mutations are disabled")
		must(t, do("GET", p+"?query="+url.QueryEscape("mutation { __typename }"), "", ""), 405, "POST")
		must(t, do("POST", p, js, `{"query":"{ a: __typename b: __typename }"}`), 200, `"a":"Query"`)
	}
}
