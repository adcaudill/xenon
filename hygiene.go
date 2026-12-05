package xenon

import (
	"html"
	"net"
	"net/http"
	"sync"
)

// Cookie prefixes and domains, and web cache poisoning (scenarios
// cookie-prefix, cookie-domain, cache-poisoning-news, csrf-forms).

// prefs sets a __Host- cookie with a Path (which browsers reject) and a
// remember-me cookie for the whole domain (scenarios cookie-prefix,
// cookie-domain). Over HTTP it sets none: the scenarios are about HTTPS.
func (a *app) prefs(w http.ResponseWriter, r *http.Request) {
	if r.TLS != nil {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		w.Header().Add("Set-Cookie", "__Host-prefs=compact; Path=/prefs; Secure; HttpOnly; SameSite=Lax")
		w.Header().Add("Set-Cookie", "remember_token=xenon-fake; Domain="+host+"; Path=/; Secure; HttpOnly; SameSite=Lax")
	}
	w.Header().Set("Cache-Control", "no-store")
	render(w, http.StatusOK, "Preferences", backLink+"<h1>Preferences</h1><p>Compact layout saved.</p>")
}

// newsCache is a shared cache in front of /news, keyed on the host and URL
// alone (scenario cache-poisoning-news); /safe/news keys on
// X-Forwarded-Host too. It holds a bounded number of entries.
type newsCache struct {
	mu      sync.Mutex
	entries map[string]string
}

const maxNewsEntries = 500

func (c *newsCache) get(key string, build func() string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if body, ok := c.entries[key]; ok {
		return body, true
	}
	if c.entries == nil || len(c.entries) >= maxNewsEntries {
		c.entries = map[string]string{}
	}
	body := build()
	c.entries[key] = body
	return body, false
}

var (
	news     newsCache
	safeNews newsCache
)

// newsPage builds its script URL from X-Forwarded-Host, as an app behind a
// proxy might.
func newsPage(r *http.Request) string {
	host := r.Host
	if f := r.Header.Get("X-Forwarded-Host"); f != "" {
		host = f
	}
	return backLink + `<h1>News</h1><p>Widgets now come in blue.</p>
<script src="//` + html.EscapeString(host) + `/static/app.js"></script>`
}

func (a *app) news(safe bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, key := &news, r.Host+r.URL.String()
		if safe {
			c, key = &safeNews, r.Host+r.URL.String()+"|"+r.Header.Get("X-Forwarded-Host")
			w.Header().Set("Vary", "X-Forwarded-Host")
		}
		body, hit := c.get(key, func() string { return newsPage(r) })
		w.Header().Set("Cache-Control", "public, max-age=60")
		if hit {
			w.Header().Set("X-Cache", "HIT")
		} else {
			w.Header().Set("X-Cache", "MISS")
		}
		render(w, http.StatusOK, "News", body)
	}
}
