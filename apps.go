package xenon

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// Application-specific scenarios: Tomcat, Struts, Jira, ASP.NET, Telerik,
// Rails, and WordPress. File contents and credentials are fake.

const tomcat401 = `<!doctype html><html lang="en"><head><title>401 Unauthorized</title></head><body>
<h1>401 Unauthorized</h1>
<p>You are not authorized to view this page. If you have not changed any configuration files, please examine
the file <tt>conf/tomcat-users.xml</tt> in your installation. That file must contain the credentials to let
you use this webapp.</p></body></html>`

const tomcat403 = `<!doctype html><html lang="en"><head><title>403 Access Denied</title></head><body>
<h1>403 Access Denied</h1>
<p>You are not authorized to view this page.</p>
<p>By default the Host Manager is only accessible from a browser running on the same machine as Tomcat. If you
wish to modify this restriction, you'll need to edit the Host Manager's context.xml file.</p>
<p>If you have not changed any configuration files, please examine the file <tt>conf/tomcat-users.xml</tt>.</p>
</body></html>`

// tomcatManager asks for credentials (scenario tomcat-manager), and accepts
// the example password (scenario tomcat-manager-password).
func (a *app) tomcatManager(w http.ResponseWriter, r *http.Request) {
	if a.managerLogin(r) {
		w.Header().Set("Content-Type", "text/html;charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>/manager</title></head><body>
<table><tr><td><font size="+2">Tomcat Web Application Manager</font></td></tr></table>
<p>Applications: /, /reports, /manager (simulated)</p></body></html>`))
		return
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="Tomcat Manager Application"`)
	w.Header().Set("Content-Type", "text/html;charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(tomcat401))
}

// tomcatHostManager refuses remote access (scenario
// tomcat-host-manager-safe).
func (a *app) tomcatHostManager(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html;charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(tomcat403))
}

// strutsShowcase is the Struts 2 sample application (scenario
// struts-sample).
func (a *app) strutsShowcase(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "Struts2 Showcase", `<h1>Struts2 Showcase</h1>
<p>Welcome! These examples demonstrate Struts 2 features: AJAX, file upload, validation, and more.</p>`)
}

// jiraDashboard identifies Jira and its version (scenario jira-detected).
func (a *app) jiraDashboard(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html;charset=UTF-8")
	_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>System Dashboard - Xenon Jira</title>
<meta name="application-name" content="JIRA" data-name="jira" data-version="7.13.0">
<meta name="ajs-version-number" content="7.13.0">
<meta name="ajs-build-number" content="713000">
</head><body><h1>System Dashboard</h1></body></html>`))
}

// jiraSignup allows anyone to create an account (scenario jira-signup).
func (a *app) jiraSignup(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html;charset=UTF-8")
	_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Sign up for Jira - Xenon Jira</title></head>
<body><form method="post" action="/jira/secure/Signup.jspa"><input name="email"><input name="fullname">
<input name="username"><input type="password" name="password"></form></body></html>`))
}

// legacyDebug answers ASP.NET's DEBUG verb: compilation debugging is on
// (scenario aspnet-debug).
func (a *app) legacyDebug(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Command") != "stop-debug" && r.Header.Get("Command") != "start-debug" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/html")
	_, _ = w.Write([]byte("OK"))
}

// legacyHandler answers any name with an ASP.NET extension under /legacy/,
// as IIS does when the handlers are mapped (scenario aspnet-handlers):
// .rem and .soap reach .NET Remoting.
func (a *app) legacyHandler(w http.ResponseWriter, r *http.Request) bool {
	p := strings.ToLower(r.URL.Path)
	if !strings.HasPrefix(p, "/legacy/") {
		return false
	}
	switch {
	case strings.HasSuffix(p, ".rem") || strings.HasSuffix(p, ".soap"):
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("System.Runtime.Remoting.RemotingException: Requested Service not found\r\n"))
		return true
	case strings.HasSuffix(p, ".aspx") || strings.HasSuffix(p, ".asmx") || strings.HasSuffix(p, ".ashx"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<html><head><title>The resource cannot be found.</title></head><body>
<h1>Server Error in '/' Application.</h1><h2><i>The resource cannot be found.</i></h2>
<b>Description: </b>HTTP 404. The resource you are looking for (or one of its dependencies) could have been removed.
</body></html>`))
		return true
	}
	return false
}

// telerikResource serves Telerik's WebResource handler; with type=rau it
// confirms RadAsyncUpload (scenario telerik-rau). The message's typo is
// Telerik's.
func (a *app) telerikResource(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("type") == "rau" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{ "message" : "RadAsyncUpload handler is registered succesfully, however, it may not be accessed directly." }`)) //nolint:misspell // Telerik's own text
		return
	}
	w.Header().Set("Content-Type", "application/x-javascript")
	_, _ = w.Write([]byte("/* Telerik.Web.UI 2017.1.118 (simulated) */\nvar Telerik = Telerik || {};\n"))
}

const fakePasswd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
	"xenon:x:1000:1000:Xenon (simulated):/home/xenon:/bin/bash\n"

func boardBody(base string) string {
	return backLink + `<h1>Message Board</h1>
<form method="post" action="` + base + `"><input type="hidden" name="authenticity_token" value="x">
<textarea name="message"></textarea><button>Post</button></form>
<ul><li>Welcome to the board!</li></ul>`
}

// railsHeaders are Rails defaults; the X-Runtime value matches /api/status so
// the disclosure is reported once (scenario header-disclosure-runtime).
func railsHeaders(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Runtime", "0.012846")
	w.Header().Set("Cache-Control", "max-age=0, private, must-revalidate")
	cookie := "_xenon_board_session=c2Vzc2lvbg%3D%3D--1a2b3c; path=/; HttpOnly; SameSite=Lax"
	if r.TLS != nil {
		cookie += "; Secure"
	}
	w.Header().Set("Set-Cookie", cookie)
}

// board is a Rails page that renders the file named by a crafted Accept
// header (scenario rails-cve-2019-5418). The "file" is fake.
func (a *app) board(w http.ResponseWriter, r *http.Request) {
	railsHeaders(w, r)
	if accept := r.Header.Get("Accept"); strings.Contains(accept, "../") && strings.Contains(accept, "passwd") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(fakePasswd))
		return
	}
	render(w, http.StatusOK, "Xenon Board", `<meta name="csrf-param" content="authenticity_token" />`+boardBody("/board"))
}

// safeBoard is patched: the Accept header only selects formats (scenario
// rails-cve-2019-5418-safe).
func (a *app) safeBoard(w http.ResponseWriter, r *http.Request) {
	railsHeaders(w, r)
	render(w, http.StatusOK, "Xenon Board", `<meta name="csrf-param" content="authenticity_token" />`+boardBody("/safe/board"))
}

// wpUsers lists users through the WordPress REST API (scenario
// wordpress-user-enum).
func (a *app) wpUsers(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	_, _ = w.Write([]byte(`[{"id":1,"name":"admin","url":"","description":"","link":"/blog/author/admin/","slug":"admin"},` +
		`{"id":3,"name":"Jane Writer","url":"","description":"","link":"/blog/author/jane/","slug":"jane"}]`))
}

// wpHello fails when requested directly, showing the install path
// (scenario wordpress-path-disclosure).
func (a *app) wpHello(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte("<br />\n<b>Fatal error</b>:  Uncaught Error: Call to undefined function add_action() in " +
		"<b>/var/www/xenon/blog/wp-content/plugins/hello.php</b>:69\nStack trace:\n#0 {main}\n  thrown in " +
		"<b>/var/www/xenon/blog/wp-content/plugins/hello.php</b> on line <b>69</b><br />\n"))
}

// knownMethods are the verbs xenon's front end handles itself.
var knownMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodDelete: true, http.MethodPatch: true, http.MethodOptions: true, http.MethodTrace: true,
	"PROPFIND": true, "DEBUG": true,
}

// tomcatVersion is the Tomcat behind the front end (scenario
// tomcat-version-probes); its normal 404s are custom, so only other errors
// show it.
const tomcatVersion = "9.0.31"

func tomcatError(w http.ResponseWriter, status int, title, description string) {
	w.Header().Set("Content-Type", "text/html;charset=utf-8")
	w.Header().Set("Content-Language", "en")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="en"><head><title>HTTP Status %[1]d – %[2]s</title></head><body>`+
		`<h1>HTTP Status %[1]d – %[2]s</h1><hr class="line" /><p><b>Type</b> Status Report</p>`+
		`<p><b>Description</b> %[3]s</p><hr class="line" /><h3>Apache Tomcat/%[4]s</h3></body></html>`,
		status, title, description, tomcatVersion)
}

// Manager accounts, as in tomcat-users.xml (scenario
// tomcat-manager-password): the documentation's example password.
var managerUsers = map[string]string{"tomcat": "s3cret"}

// lockout mimics Tomcat's LockOutRealm: five failures lock a user (for five
// minutes in Tomcat; for the life of the server here), and a success resets
// the count.
type lockout struct {
	mu       sync.Mutex
	failures map[string]int
}

// managerLogin returns whether the request carries valid credentials.
func (a *app) managerLogin(r *http.Request) bool {
	user, pass, ok := r.BasicAuth()
	if !ok {
		return false
	}
	l := &a.managerLock
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failures[user] >= 5 {
		return false
	}
	if want, exists := managerUsers[user]; exists && pass == want {
		l.failures[user] = 0
		return true
	}
	l.failures[user]++
	return false
}
