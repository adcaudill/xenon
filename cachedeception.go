package xenon

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Web cache deception, simulated: an edge cache in front of a few
// sections of the site, each section's application reading paths as a
// real framework does, as test/labs/cache-deception in yawast2 showed
// them on real software:
//
//   - /wallet/ (scenario wcd-matrix-delimiter): Spring's matrix variables,
//     so /wallet/balance;x.css is /wallet/balance, and the cache stores
//     static extensions ignoring the origin's headers (nginx with
//     proxy_ignore_headers). Its twin, /safe/wallet/, marks the page
//     no-store, and its cache honors that.
//   - /billing/ (wcd-path-info): PHP's PATH_INFO, so
//     /billing/statement.php/x.css is the statement. Its twin answers only
//     the page's own path.
//   - /rewards/ (wcd-format-extension): a Rails action rendering without
//     respond_to answers /rewards/summary.css with the page. The cache
//     keys on the query string. Its twin answers other formats with 406.
//   - /media/ (wcd-static-normalization): the cache stores everything
//     under /media/, matched on the URL as it came (Varnish), and the web
//     server in front of the application decodes and resolves the path
//     (nginx), so /media/x/..%2f..%2fdocuments/inbox is the inbox. Its
//     twin's inbox sends Vary: Cookie, which the cache keys on (as Flask's
//     session does).
//
// Each section's index sets the section's own session cookie; its page
// greets the visitor by it. Nothing is cached anywhere else.

// edgeRule is the cache's rule for one section.
type edgeRule struct {
	prefix string
	// dir stores everything under prefix; otherwise static extensions.
	dir bool
	// ignore stores responses whatever their Cache-Control and Set-Cookie.
	ignore bool
	// normalize resolves the path (decoded) before the application sees
	// it: the web server between the cache and the application.
	normalize bool
}

var edgeRules = []edgeRule{
	{prefix: "/wallet/", ignore: true},
	{prefix: "/safe/wallet/"},
	{prefix: "/billing/", ignore: true},
	{prefix: "/safe/billing/", ignore: true},
	{prefix: "/rewards/", ignore: true},
	{prefix: "/safe/rewards/", ignore: true},
	{prefix: "/media/", dir: true, ignore: true, normalize: true},
}

var edgeStatic = regexp.MustCompile(`(?i)\.(?:css|js|png|jpg|gif|ico|svg|woff2?)$`)

type edgeEntry struct {
	status  int
	header  http.Header
	body    []byte
	expires time.Time
}

// edgeCache is the simulated cache.
type edgeCache struct {
	mu      sync.Mutex
	entries map[string]edgeEntry
}

// maxEdgeEntries bounds what the cache holds; it is emptied when full.
const maxEdgeEntries = 2000

func newEdgeCache() *edgeCache { return &edgeCache{entries: map[string]edgeEntry{}} }

// wrap puts the cache in front of next, for the sections it has rules for.
func (c *edgeCache) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _, _ := strings.Cut(r.RequestURI, "?")
		var rule *edgeRule
		for i := range edgeRules {
			if strings.HasPrefix(raw, edgeRules[i].prefix) {
				rule = &edgeRules[i]
				break
			}
		}
		if rule == nil || r.Method != http.MethodGet {
			next.ServeHTTP(w, r)
			return
		}
		stores := rule.dir || edgeStatic.MatchString(raw)
		key := r.RequestURI
		if stores {
			c.mu.Lock()
			e, ok := c.entries[key]
			if !ok {
				e, ok = c.entries[key+"\x00"+r.Header.Get("Cookie")]
			}
			c.mu.Unlock()
			if ok && time.Now().Before(e.expires) {
				for k, v := range e.header {
					w.Header()[k] = v
				}
				w.Header().Set("X-Cache", "HIT")
				w.WriteHeader(e.status)
				_, _ = w.Write(e.body)
				return
			}
		}
		if rule.normalize {
			// The web server in front of the documents application (and
			// the cache's /media/) resolves the path; elsewhere, nothing
			// is served from a resolved path.
			if d, err := url.PathUnescape(raw); err == nil {
				if clean := path.Clean(d); clean != d {
					if !strings.HasPrefix(clean, "/documents/") && !strings.HasPrefix(clean, "/safe/documents/") && !strings.HasPrefix(clean, "/media/") {
						http.NotFound(w, r)
						return
					}
					r = r.Clone(r.Context())
					r.URL.Path, r.URL.RawPath = clean, ""
				}
			}
		}
		rec := httptest.NewRecorder()
		next.ServeHTTP(rec, r)
		res := rec.Result()
		body := rec.Body.Bytes()
		cc := strings.ToLower(res.Header.Get("Cache-Control"))
		private := strings.Contains(cc, "no-store") || strings.Contains(cc, "private") || len(res.Header.Values("Set-Cookie")) > 0
		if stores && res.StatusCode == http.StatusOK && (rule.ignore || !private) {
			k := key
			if strings.Contains(strings.ToLower(res.Header.Get("Vary")), "cookie") {
				k += "\x00" + r.Header.Get("Cookie")
			}
			h := res.Header.Clone()
			h.Del("Set-Cookie")
			c.mu.Lock()
			if len(c.entries) >= maxEdgeEntries {
				c.entries = map[string]edgeEntry{}
			}
			c.entries[k] = edgeEntry{status: res.StatusCode, header: h, body: body, expires: time.Now().Add(time.Minute)}
			c.mu.Unlock()
		}
		for k, v := range res.Header {
			w.Header()[k] = v
		}
		if stores {
			w.Header().Set("X-Cache", "MISS")
		}
		w.WriteHeader(res.StatusCode)
		_, _ = w.Write(body)
	})
}

// edgeSection is a section's session cookie and account page.
type edgeSection struct {
	title, cookie, page, css string
}

// edgeIndex sets the section's session cookie and links to its page.
func edgeIndex(s edgeSection) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(s.cookie); err != nil || c.Value == "" {
			b := make([]byte, 12)
			_, _ = rand.Read(b)
			http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is set over HTTPS: xenon is served over both
				Name: s.cookie, Value: hex.EncodeToString(b), Path: "/", HttpOnly: true,
				Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode})
		}
		w.Header().Set("Cache-Control", "no-store")
		render(w, http.StatusOK, s.title, backLink+`<link rel="stylesheet" href="`+s.css+`"><h1>`+s.title+
			`</h1><p><a href="`+s.page+`">Your account</a></p>`)
	}
}

// edgePage is the section's personal page: it greets the visitor by the
// session cookie.
func edgePage(s edgeSection, w http.ResponseWriter, r *http.Request) {
	name := "a guest"
	if c, err := r.Cookie(s.cookie); err == nil && len(c.Value) >= 6 {
		name = "member-" + c.Value[:6]
	}
	render(w, http.StatusOK, s.title, backLink+`<link rel="stylesheet" href="`+s.css+`"><h1>Your account</h1><p>Signed in as `+name+
		`</p><p>Card ending 4242, balance $1,234.56</p>`)
}

func edgeCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css")
	_, _ = w.Write([]byte("body { font-family: sans-serif; }\n"))
}

var (
	walletSection     = edgeSection{"Wallet", "wallet_session", "/wallet/balance", "/wallet/app.css"}
	safeWalletSection = edgeSection{"Wallet (safe)", "wallet_session", "/safe/wallet/balance", "/safe/wallet/app.css"}
	billingSection    = edgeSection{"Billing", "billing_session", "/billing/statement.php", "/billing/app.css"}
	safeBillSection   = edgeSection{"Billing (safe)", "billing_session", "/safe/billing/statement.php", "/safe/billing/app.css"}
	rewardsSection    = edgeSection{"Rewards", "rewards_session", "/rewards/summary", "/rewards/app.css"}
	safeRewardSection = edgeSection{"Rewards (safe)", "rewards_session", "/safe/rewards/summary", "/safe/rewards/app.css"}
	docsSection       = edgeSection{"Documents", "docs_session", "/documents/inbox", "/media/app.css"}
	safeDocsSection   = edgeSection{"Documents (safe)", "docs_session", "/safe/documents/inbox", "/media/app.css"}
)

var formatExt = regexp.MustCompile(`\.[A-Za-z0-9]+$`)

func cacheDeceptionRoutes(mux *http.ServeMux) {
	for _, s := range []edgeSection{walletSection, safeWalletSection, billingSection, safeBillSection, rewardsSection, safeRewardSection} {
		mux.HandleFunc("GET "+path.Dir(s.page)+"/{$}", edgeIndex(s))
		mux.HandleFunc("GET "+s.css, edgeCSS)
	}
	// Spring: ";" starts matrix variables, the page whatever follows.
	mux.HandleFunc("GET /wallet/", func(w http.ResponseWriter, r *http.Request) {
		if p, _, _ := strings.Cut(r.URL.Path, ";"); p == walletSection.page {
			edgePage(walletSection, w, r)
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("GET /safe/wallet/", func(w http.ResponseWriter, r *http.Request) {
		if p, _, _ := strings.Cut(r.URL.Path, ";"); p == safeWalletSection.page {
			w.Header().Set("Cache-Control", "no-store")
			edgePage(safeWalletSection, w, r)
			return
		}
		http.NotFound(w, r)
	})
	// PHP: the script answers anything after its name (PATH_INFO).
	mux.HandleFunc("GET /billing/", func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Path; p == billingSection.page || strings.HasPrefix(p, billingSection.page+"/") {
			edgePage(billingSection, w, r)
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("GET /safe/billing/statement.php", func(w http.ResponseWriter, r *http.Request) { edgePage(safeBillSection, w, r) })
	// Rails: an extension is the format; the action renders the page for
	// any. The safe twin's respond_to answers only HTML.
	mux.HandleFunc("GET /rewards/", func(w http.ResponseWriter, r *http.Request) {
		if formatExt.ReplaceAllString(r.URL.Path, "") == rewardsSection.page {
			edgePage(rewardsSection, w, r)
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("GET /safe/rewards/", func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == safeRewardSection.page || p == safeRewardSection.page+".html":
			edgePage(safeRewardSection, w, r)
		case formatExt.ReplaceAllString(p, "") == safeRewardSection.page:
			http.Error(w, "406 Not Acceptable", http.StatusNotAcceptable)
		default:
			http.NotFound(w, r)
		}
	})
	// Documents behind the resolving web server; the safe twin's inbox
	// varies by cookie.
	mux.HandleFunc("GET /documents/{$}", edgeIndex(docsSection))
	mux.HandleFunc("GET /safe/documents/{$}", edgeIndex(safeDocsSection))
	mux.HandleFunc("GET /media/app.css", edgeCSS)
	mux.HandleFunc("GET /documents/inbox", func(w http.ResponseWriter, r *http.Request) { edgePage(docsSection, w, r) })
	mux.HandleFunc("GET /safe/documents/inbox", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", "Cookie")
		edgePage(safeDocsSection, w, r)
	})
}
