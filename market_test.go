package xenon

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestMarket(t *testing.T) {
	srv := newServer(t)
	if r := get(t, srv, "/market/"); !strings.Contains(r.body, "<app-root></app-root>") {
		t.Errorf("shell: %s", r.body)
	}
	if r := get(t, srv, "/market/main.js"); !strings.Contains(r.body, "path:`lookup`") || !strings.Contains(r.body, `"/market/account"`) {
		t.Error("script")
	}
	postJSON := func(path, body string) result {
		t.Helper()
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return read(t, resp, time.Now())
	}
	if r := postJSON("/market/api/feedback", `{"comment":"x'","rating":1}`); !strings.Contains(r.body, "error in your SQL syntax") {
		t.Errorf("feedback: %s", r.body)
	}
	if r := postJSON("/market/api/feedback", `{"comment":"x","rating":1}`); r.status != 200 {
		t.Errorf("feedback: %d", r.status)
	}
	if r := get(t, srv, "/market/api/orders/1'"); !strings.Contains(r.body, "SyntaxError") {
		t.Errorf("order: %s", r.body)
	}
	if r := postJSON("/market/api/bulk", `{"lines":"'"}`); !strings.Contains(r.body, "notevil") {
		t.Errorf("bulk: %s", r.body)
	}
	if r := postJSON("/market/api/bulk", `{"lines":"''"}`); r.status != 200 {
		t.Errorf("bulk empty string: %d", r.status)
	}
	if r := post(t, srv, "/market/account", url.Values{"name": {"yw#{7*6}"}}); r.status != http.StatusFound {
		t.Errorf("account: %d", r.status)
	}
	if r := get(t, srv, "/market/account?saved=1"); !strings.Contains(r.body, "Signed in as yw42") {
		t.Errorf("account: %s", r.body)
	}
}
