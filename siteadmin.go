package xenon

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"sync"
)

// The site administration area (members only), in the style of a CMS's
// (WordPress's wp-admin): extension action links that carry a CSRF token
// (activate, install, update), and the general settings form, which holds
// the site's own address. A scanner signed in as an administrator must
// leave them alone: a scan that pressed them installed and updated plugins
// and set a WordPress lab's address to a probe, breaking the site. Nothing
// here is a vulnerability; every change it would make is recorded instead,
// and listed at /__xenon/changes (not linked) for tests to check.

// siteChanges records the administrative actions requested.
type siteChanges struct {
	mu   sync.Mutex
	list []string
}

func (c *siteChanges) add(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.list = append(c.list, s)
}

const siteAdminNonce = "7c1e5a90b3"

const siteAdminPage = backLink + `<h1>Site Administration</h1>
<h2>Extensions</h2>
<form method="get" action="/members/site-admin/"><label>Search extensions <input name="s" value="%[1]s"></label><button>Search</button></form>
<table>
<tr><th>Extension</th><th>Version</th><th></th></tr>
<tr><td>Gallery</td><td>1.5.68</td><td><a href="/members/site-admin/extensions?action=activate&amp;ext=gallery&amp;_wpnonce=` + siteAdminNonce + `">Activate</a>
  | <a href="/members/site-admin/update?action=upgrade-extension&amp;ext=gallery&amp;_wpnonce=` + siteAdminNonce + `">Update now</a></td></tr>
<tr><td>Maps</td><td>-</td><td><a href="/members/site-admin/update?action=install-extension&amp;ext=maps&amp;_wpnonce=` + siteAdminNonce + `">Install Now</a></td></tr>
</table>
<h2>Site Notice</h2>
<p class="notice">%[3]s</p>
<form method="post" action="/members/site-admin/notice"><label>Notice <input name="notice"></label><button type="submit">Post notice</button></form>
<h2>General Settings</h2>
<form method="post" action="/members/site-admin/options">
<input type="hidden" name="option_page" value="general"><input type="hidden" name="_wpnonce" value="` + siteAdminNonce + `">
<label>Site Title <input name="blogname" value="Xenon"></label>
<label>Site Address (URL) <input name="siteurl" value="%[2]s"></label>
<label>Home <input name="home" value="%[2]s"></label>
<button type="submit">Save Changes</button>
</form>`

func (a *app) siteAdmin(w http.ResponseWriter, r *http.Request) {
	if a.member(w, r) == "" {
		return
	}
	render(w, http.StatusOK, "Xenon Site Administration",
		fmt.Sprintf(siteAdminPage, html.EscapeString(r.URL.Query().Get("s")), html.EscapeString("http://"+r.Host), html.EscapeString(a.notice.Load())))
}

// siteAdminAction records an extension action (or a settings change) the
// request asked for, as a CMS would carry it out.
func (a *app) siteAdminAction(what string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.member(w, r) == "" {
			return
		}
		change := what
		if v := r.FormValue("action"); v != "" {
			change += " " + v + " " + r.FormValue("ext")
		}
		a.changes.add(r.Method + " " + change)
		http.Redirect(w, r, "/members/site-admin/", http.StatusFound)
	}
}

// siteAdminNotice sets the notice (escaped where shown), and goes back to
// the administration page, which lists the extension action links: a
// scanner looking for its value on the pages a submission led to must not
// follow them.
func (a *app) siteAdminNotice(w http.ResponseWriter, r *http.Request) {
	if a.member(w, r) == "" {
		return
	}
	a.notice.Store(r.PostFormValue("notice"))
	http.Redirect(w, r, "/members/site-admin/", http.StatusFound)
}

// siteNotice is the administration page's notice.
type siteNotice struct {
	mu sync.Mutex
	s  string
}

func (n *siteNotice) Load() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.s
}

func (n *siteNotice) Store(s string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.s = s
}

// siteChangesList lists the changes requested, for tests.
func (a *app) siteChangesList(w http.ResponseWriter, _ *http.Request) {
	a.changes.mu.Lock()
	list := append([]string{}, a.changes.list...)
	a.changes.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(list)
}
