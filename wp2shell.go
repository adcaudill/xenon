package xenon

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
)

// A simulated WordPress 7.0.1 (scenario wordpress-wp2shell) and 7.0.2
// (wordpress-wp2shell-safe), versions hidden, answering the REST batch
// endpoint as each does for wp2shell's nested batch (CVE-2026-63030,
// CVE-2026-60137). Nothing is parsed as SQL or dispatched: the responses
// are what WordPress returns for the probe's shapes.

const pressIndex = `{"name":"Xenon Press","namespaces":["oembed\/1.0","wp\/v2","wp-site-health\/v1","wp-block-editor\/v1","wp-abilities\/v1"],"routes":{}}`

// wpCondition is the probe's author_exclude: a condition inside the NOT
// IN list, the list reopened after it.
var wpCondition = regexp.MustCompile(`^0\) AND \((\d+)=(\d+)\) AND post_author NOT IN \(0$`)

func (a *app) press(prefix string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		render(w, http.StatusOK, "Xenon Press", `<link rel="stylesheet" href="`+prefix+`wp-content/themes/twentytwentyfive/style.css" />`+
			backLink+`<h1>Xenon Press</h1><article><h2>Krypton's quieter neighbor</h2><p>Posted by editor</p></article>`)
	}
}

func pressJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

type wpSub struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body"`
}

const wpPost = `{"id":12,"slug":"kryptons-quieter-neighbor","status":"publish","type":"post","title":{"rendered":"Krypton&#8217;s quieter neighbor"}}`

func wpErr(code, msg string, status int) string {
	return fmt.Sprintf(`{"body":{"code":%q,"message":%q,"data":{"status":%d}},"status":%d,"headers":[]}`, code, msg, status, status)
}

const wpParseFailed = `{"body":{"code":"parse_path_failed","message":"Could not parse the path.","data":{"status":400}},"status":400,"headers":[]}`

// pressBatch answers POST <prefix>wp-json/batch/v1. Vulnerable, the outer
// [unparsable, POST /wp/v2/posts {requests: inner}, POST /batch/v1] runs
// the posts request with the batch handler, and the inner [unparsable,
// GET /wp/v2/posts/<id>, GET /wp/v2/posts] runs the request for the post
// with the list's handler: posts for a true author_exclude condition (or
// none given), none for a false one. Fixed, each request has its own
// handler: an anonymous visitor can't create posts.
func (a *app) pressBatch(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var outer struct {
			Requests []wpSub `json:"requests"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&outer) != nil {
			pressJSON(w, http.StatusBadRequest, `{"code":"rest_invalid_json","message":"Invalid JSON body passed.","data":{"status":400}}`)
			return
		}
		cannotCreate := wpErr("rest_cannot_create", "Sorry, you are not allowed to create posts as this user.", 401)
		if safe || len(outer.Requests) != 3 || outer.Requests[0].Path != "///" || outer.Requests[1].Path != "/wp/v2/posts" {
			pressJSON(w, http.StatusMultiStatus, `{"responses":[`+wpParseFailed+`,`+cannotCreate+`,`+cannotCreate+`]}`)
			return
		}
		var inner struct {
			Requests []wpSub `json:"requests"`
		}
		_ = json.Unmarshal(outer.Requests[1].Body, &inner)
		if len(inner.Requests) != 3 || inner.Requests[0].Path != "///" {
			pressJSON(w, http.StatusMultiStatus, `{"responses":[`+wpParseFailed+`,`+cannotCreate+`,`+cannotCreate+`]}`)
			return
		}
		list := "[" + wpPost + "]"
		if u, err := url.Parse(inner.Requests[1].Path); err == nil {
			if ex := u.Query().Get("author_exclude"); ex != "" {
				m := wpCondition.FindStringSubmatch(ex)
				if m == nil {
					list = "[]"
				} else if m[1] != m[2] {
					list = "[]"
				}
			}
		}
		innerResp := `{"body":{"responses":[` + wpParseFailed + `,{"body":` + list + `,"status":200,"headers":{"X-WP-Total":1,"X-WP-TotalPages":1}},` +
			`{"body":[` + wpPost + `],"status":200,"headers":{"X-WP-Total":1,"X-WP-TotalPages":1}}]},"status":207,"headers":[]}`
		pressJSON(w, http.StatusMultiStatus, `{"responses":[`+wpParseFailed+`,`+innerResp+`,`+
			wpErr("rest_missing_callback_param", "Missing parameter(s): requests", 400)+`]}`)
	}
}
