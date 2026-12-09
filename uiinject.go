package xenon

import (
	"html"
	"net/http"
	"regexp"
	"strings"
)

// The pages here HTML-encode what they reflect, as template engines do, so
// none is cross-site scripting; what they reflect still controls CSS, a
// link, a form's action, or the document's base URL. lockedCSP keeps them
// harmless in a browser: no scripts or style sheets from anywhere, forms
// post only to xenon, and <base> can't move relative URLs off it.
const lockedCSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'self'"

// cssValue is the safe twins' allowlist: a hex color or a color name.
var cssValue = regexp.MustCompile(`^(#[0-9a-fA-F]{3,6}|[a-z]{3,20})$`)

func safeCSS(v, def string) string {
	if cssValue.MatchString(v) {
		return v
	}
	return def
}

// webURL is the vulnerable pages' check: an http(s) URL or a path. It keeps
// javascript: out, and lets any host in (https://elsewhere, //elsewhere).
func webURL(v, def string) string {
	lv := strings.ToLower(v)
	if strings.HasPrefix(lv, "http://") || strings.HasPrefix(lv, "https://") || strings.HasPrefix(v, "/") {
		return v
	}
	return def
}

// localPath is the safe twins' check: a path on this site only.
func localPath(v, def string) string {
	if strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//") && !strings.HasPrefix(v, `/\`) {
		return v
	}
	return def
}

func themeBody(action, accent string) string {
	return backLink + `<h1>Theme Preview</h1>
<form method="get" action="` + action + `">
  <input type="text" name="accent" placeholder="Accent color" />
  <button type="submit">Preview</button>
</form>
<div class="hero" style="margin-top:24px; padding:16px; border:3px solid; border-color: ` + accent + `">
  <strong>Your dashboard</strong>
</div>`
}

// theme reflects accent into a style attribute (scenario css-injection-style-attr).
func (a *app) theme(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", lockedCSP)
	render(w, http.StatusOK, "Xenon Theme", themeBody("/theme", html.EscapeString(r.URL.Query().Get("accent"))))
}

func (a *app) safeTheme(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", lockedCSP)
	render(w, http.StatusOK, "Xenon Theme", themeBody("/safe/theme", safeCSS(r.URL.Query().Get("accent"), "teal")))
}

func bannerBody(action, bg string) string {
	return `<style>
  .banner { padding: 16px; background: ` + bg + `; }
</style>` + backLink + `<h1>Announcement Banner</h1>
<form method="get" action="` + action + `">
  <input type="text" name="bg" placeholder="Background" />
  <button type="submit">Preview</button>
</form>
<div class="banner">Scheduled maintenance on Saturday.</div>`
}

// banner reflects bg into a style element (scenario css-injection-style-block).
func (a *app) banner(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", lockedCSP)
	render(w, http.StatusOK, "Xenon Banner", bannerBody("/banner", html.EscapeString(r.URL.Query().Get("bg"))))
}

func (a *app) safeBanner(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", lockedCSP)
	render(w, http.StatusOK, "Xenon Banner", bannerBody("/safe/banner", safeCSS(r.URL.Query().Get("bg"), "white")))
}

func printBody(sheet string) string {
	return `<link rel="stylesheet" href="` + sheet + `">` + backLink + `<h1>Printable Invoice</h1>
<p>Invoice #10442: 3 widgets, $42.00.</p>`
}

// print imports the style sheet the URL names (scenario css-injection-import).
func (a *app) print(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", lockedCSP)
	render(w, http.StatusOK, "Xenon Invoice", printBody(html.EscapeString(r.URL.Query().Get("stylesheet"))))
}

// safePrint takes a style name, not a URL.
func (a *app) safePrint(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", lockedCSP)
	name := "default"
	if r.URL.Query().Get("style") == "compact" {
		name = "compact"
	}
	render(w, http.StatusOK, "Xenon Invoice", printBody("/static/css/print-"+name+".css"))
}

func storyBody(back string) string {
	return backLink + `<h1>Release Notes</h1>
<p>Version 4.2 adds dark mode and faster search.</p>
<p><a href="` + back + `">Back to the stories</a></p>`
}

// story links back to a URL it was given (scenario link-manipulation).
func (a *app) story(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", lockedCSP)
	render(w, http.StatusOK, "Xenon Story", storyBody(html.EscapeString(webURL(r.URL.Query().Get("back"), "/"))))
}

func (a *app) safeStory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", lockedCSP)
	render(w, http.StatusOK, "Xenon Story", storyBody(html.EscapeString(localPath(r.URL.Query().Get("back"), "/"))))
}

func signInBody(action, hidden string) string {
	return backLink + `<h1>Account Sign-in</h1>
<form method="post" action="` + action + `">` + hidden + `
  <input type="text" name="username" placeholder="Username" />
  <input type="password" name="password" placeholder="Password" />
  <button type="submit">Sign in</button>
</form>`
}

// accountSignIn posts the sign-in form to the URL it was given (scenario
// form-action-hijacking).
func (a *app) accountSignIn(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", lockedCSP)
	action := html.EscapeString(webURL(r.URL.Query().Get("continue"), "/account/sign-in"))
	render(w, http.StatusOK, "Xenon Sign-in", signInBody(action, ""))
}

// safeAccountSignIn posts to itself, carrying where to go next in a field.
func (a *app) safeAccountSignIn(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", lockedCSP)
	next := html.EscapeString(localPath(r.URL.Query().Get("continue"), "/"))
	render(w, http.StatusOK, "Xenon Sign-in", signInBody("/safe/account/sign-in", `
  <input type="hidden" name="continue" value="`+next+`" />`))
}

func (a *app) accountSignInPost(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Xenon Sign-in", backLink+`<p class="alert-error">Unknown username or password.</p>`)
}

func handbookBody(base string) string {
	return `<base href="` + base + `">` + backLink + `<h1>Employee Handbook</h1>
<p>Chapter 1: Getting started.</p>
<script src="js/handbook.js"></script>`
}

// handbook sets the document's base URL from the query; its script's URL
// is relative (scenario base-href-injection).
func (a *app) handbook(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", lockedCSP)
	render(w, http.StatusOK, "Xenon Handbook", handbookBody(html.EscapeString(webURL(r.URL.Query().Get("base"), "/handbook/"))))
}

func (a *app) safeHandbook(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Security-Policy", lockedCSP)
	render(w, http.StatusOK, "Xenon Handbook", handbookBody("/handbook/"))
}

func (a *app) handbookJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript")
	_, _ = w.Write([]byte("document.title = 'Handbook';\n"))
}
