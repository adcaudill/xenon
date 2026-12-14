// Package xenon is a web application that simulates security vulnerabilities
// for testing security scanners.
//
// Every vulnerability is simulated: responses look like the real thing (real
// database error messages, real command output, real timing differences) but
// nothing is executed, queried, or stored. Most vulnerable scenarios have a
// safe twin under /safe/ that implements the same feature correctly, so
// scanners can be tested for false positives as well as detections.
//
// The application can be embedded in Go tests:
//
//	srv := httptest.NewServer(xenon.New(xenon.Options{}))
//	defer srv.Close()
package xenon

import (
	"embed"
	"net/http"
	"sync"
	"time"
)

//go:embed web
var webFS embed.FS

// Options configures the application.
type Options struct {
	// TimingDelay is the extra latency added for known users by the
	// timing-oracle scenarios. Default 200ms.
	TimingDelay time.Duration
	// MaxSleep caps the delay produced by simulated SLEEP()/sleep payloads.
	// Default 10s.
	MaxSleep time.Duration
	// SessionRequests, if set, ends a session after this many requests to
	// the members area, as an expiring session would: a scanner must sign
	// in again (scenario session-expiry). 0 means sessions never expire.
	SessionRequests int
	// Lookup, if set, is called with the host a blind scenario's payload
	// names, where the evaluator it simulates would look the host up (an
	// out-of-band check's DNS query). xenon makes no lookup of its own.
	Lookup func(host string)
	// Proxy turns on the server-wide proxy scenarios (open-proxy,
	// host-routing): requests for other hosts, by absolute URL, CONNECT,
	// or the Host header, answered from canned pages. Off by default:
	// requests built by net/http/httptest carry Host example.com.
	Proxy bool
}

func (o *Options) defaults() {
	if o.TimingDelay <= 0 {
		o.TimingDelay = 200 * time.Millisecond
	}
	if o.MaxSleep <= 0 {
		o.MaxSleep = 10 * time.Second
	}
}

type app struct {
	opts Options
	// mux serves xenon's pages, for the link preview's simulated fetch.
	mux *http.ServeMux
	// managerLock tracks failed Tomcat Manager logins per user.
	managerLock lockout
	// jspUploads holds JSP files PUT into /reports/.
	jspUploads uploadStore
	// sessions are the session cookies /login has issued (the members area
	// requires one).
	sessions sync.Map
	// sessionUses counts each session's members-area requests
	// (Options.SessionRequests).
	sessionUses sync.Map
	// portal holds the portal's sessions (portal.go).
	portal portalSessions
	// jwtSecret signs the JWT API's tokens (jwtapi.go).
	jwtSecret string
	// csrf holds the anti-CSRF tokens issued by the preferences forms.
	csrf csrfTokens
	// changes are the administrative actions /members/site-admin/ was
	// asked to take (siteadmin.go).
	changes siteChanges
	notice  siteNotice
	// penpal holds the pen-pal display names (penpal.go).
	penpal penpals
}

// New returns the xenon HTTP handler.
func New(opts Options) http.Handler {
	opts.defaults()
	a := &app{opts: opts, managerLock: lockout{failures: map[string]int{}}, jspUploads: uploadStore{files: map[string]string{}},
		portal: portalSessions{users: map[string]string{}}, jwtSecret: sessionToken(),
		csrf: csrfTokens{byForm: map[string]string{}}}
	mux := http.NewServeMux()
	a.mux = mux // the link preview "fetches" xenon's own pages through it
	a.portalRoutes(mux)
	a.consoleRoutes(mux)
	a.settingsRoutes(mux)
	mux.HandleFunc("GET /listing", a.listing(false))
	mux.HandleFunc("GET /widget", a.widgetPage(false))
	mux.HandleFunc("GET /safe/widget", a.widgetPage(true))
	mux.HandleFunc("GET /welcome-card", a.welcomeCard(false))
	mux.HandleFunc("GET /safe/welcome-card", a.welcomeCard(true))
	mux.HandleFunc("GET /reports/export", a.reportExport(false))
	mux.HandleFunc("GET /safe/reports/export", a.reportExport(true))
	mux.HandleFunc("GET /products/lookup", a.productLookup(false))
	mux.HandleFunc("GET /safe/products/lookup", a.productLookup(true))
	mux.HandleFunc("GET /safe/listing", a.listing(true))
	a.jwtRoutes(mux)
	crossOriginRoutes(mux)
	rscRoutes(mux)
	springRoutes(mux)
	cstiRoutes(mux)
	domSinkRoutes(mux)
	a.csrfTokenRoutes(mux)
	a.csrfHeaderRoutes(mux)
	soapRoutes(mux)
	websocketRoutes(mux)
	cacheDeceptionRoutes(mux)

	mux.HandleFunc("GET /{$}", a.home)
	mux.HandleFunc("POST /{$}", a.home) // the home page answers posts too (scenario smuggling-cl-te sends them)
	mux.HandleFunc("GET /.well-known/xenon/scenarios.json", a.manifest)

	mux.HandleFunc("GET /search", a.searchForm(false))
	mux.HandleFunc("POST /search", a.searchPost)
	mux.HandleFunc("GET /safe/search", a.searchForm(true))
	mux.HandleFunc("POST /safe/search", a.safeSearchPost)

	mux.HandleFunc("GET /product", a.product)
	mux.HandleFunc("GET /goods/{$}", storeHome("/goods"))
	mux.HandleFunc("GET /safe/goods/{$}", storeHome("/safe/goods"))
	mux.HandleFunc("GET /goods/item", storeItem(false))
	mux.HandleFunc("GET /safe/goods/item", storeItem(true))
	mux.HandleFunc("GET /safe/goods/search", storeSearch)
	mux.HandleFunc("GET /safe/product", a.safeProduct)

	mux.HandleFunc("GET /go", a.goRedirect)
	mux.HandleFunc("GET /safe/go", a.safeGoRedirect)
	mux.HandleFunc("GET /dom/welcome", a.domWelcome)
	mux.HandleFunc("GET /safe/dom/welcome", a.safeDOMWelcome)
	mux.HandleFunc("GET /greet", a.greet)
	mux.HandleFunc("GET /safe/greet", a.safeGreet)

	mux.HandleFunc("GET /press/{$}", a.press("/press/"))
	mux.HandleFunc("GET /press/wp-json/{$}", func(w http.ResponseWriter, _ *http.Request) { pressJSON(w, http.StatusOK, pressIndex) })
	mux.HandleFunc("POST /press/wp-json/batch/v1", a.pressBatch(false))
	mux.HandleFunc("GET /safe/press/{$}", a.press("/safe/press/"))
	mux.HandleFunc("GET /safe/press/wp-json/{$}", func(w http.ResponseWriter, _ *http.Request) { pressJSON(w, http.StatusOK, pressIndex) })
	mux.HandleFunc("POST /safe/press/wp-json/batch/v1", a.pressBatch(true))
	mux.HandleFunc("GET /staff", a.xpathStaff(false))
	mux.HandleFunc("GET /safe/staff", a.xpathStaff(true))
	mux.HandleFunc("GET /directory/people", a.directoryPeople(false))
	mux.HandleFunc("GET /safe/directory/people", a.directoryPeople(true))
	mux.HandleFunc("GET /directory/profile", a.directoryProfile(false))
	mux.HandleFunc("GET /safe/directory/profile", a.directoryProfile(true))
	mux.HandleFunc("/directory/login", a.directoryLogin(false))
	mux.HandleFunc("/safe/directory/login", a.directoryLogin(true))
	mux.HandleFunc("GET /join", a.privacyJoin(false))
	mux.HandleFunc("GET /safe/join", a.privacyJoin(true))
	mux.HandleFunc("GET /password/new", a.privacyReset(false))
	mux.HandleFunc("GET /safe/password/new", a.privacyReset(true))
	mux.HandleFunc("GET /benefits/enroll", a.privacyEnroll(false))
	mux.HandleFunc("GET /safe/benefits/enroll", a.privacyEnroll(true))
	mux.HandleFunc("GET /subscribe", a.privacySubscribe(false))
	mux.HandleFunc("GET /safe/subscribe", a.privacySubscribe(true))
	mux.HandleFunc("/club/join", a.clubJoin(false))
	mux.HandleFunc("/safe/club/join", a.clubJoin(true))
	mux.HandleFunc("/club/password", a.clubPassword(false))
	mux.HandleFunc("/safe/club/password", a.clubPassword(true))
	mux.HandleFunc("/club/apply", a.clubApply(false))
	mux.HandleFunc("/safe/club/apply", a.clubApply(true))
	for _, p := range []string{"/rec/bundle", "/g/collect", "/v1/t", "/tr"} {
		mux.HandleFunc(p, collect)
	}
	mux.HandleFunc("GET /notes", a.xincludeNotes(false))
	mux.HandleFunc("GET /safe/notes", a.xincludeNotes(true))
	mux.HandleFunc("GET /card-preview", a.xsltCard(false))
	mux.HandleFunc("GET /safe/card-preview", a.xsltCard(true))
	mux.HandleFunc("GET /quote", a.elQuote(false))
	mux.HandleFunc("GET /safe/quote", a.elQuote(true))
	mux.HandleFunc("GET /nosql/catalog", a.nosqlCatalog(false))
	mux.HandleFunc("GET /safe/nosql/catalog", a.nosqlCatalog(true))
	mux.HandleFunc("/nosql/login", a.nosqlLogin(false))
	mux.HandleFunc("/safe/nosql/login", a.nosqlLogin(true))

	mux.HandleFunc("GET /ping", a.pingForm(false))
	mux.HandleFunc("POST /ping", a.pingPost)
	mux.HandleFunc("GET /safe/ping", a.pingForm(true))
	mux.HandleFunc("POST /safe/ping", a.safePingPost)

	mux.HandleFunc("GET /login", a.loginForm(false))
	mux.HandleFunc("POST /login", a.loginPost)
	mux.HandleFunc("GET /safe/login", a.loginForm(true))
	mux.HandleFunc("POST /safe/login", a.safeLoginPost)

	mux.HandleFunc("GET /reset", a.resetForm(false))
	mux.HandleFunc("POST /reset", a.resetPost)
	mux.HandleFunc("GET /safe/reset", a.resetForm(true))
	mux.HandleFunc("POST /safe/reset", a.safeResetPost)

	mux.HandleFunc("GET /card", a.card)
	mux.HandleFunc("GET /safe/card", a.safeCard)
	mux.HandleFunc("GET /vote", a.vote)
	mux.HandleFunc("GET /safe/vote", a.safeVote)
	mux.HandleFunc("GET /suggest", a.suggest)
	mux.HandleFunc("GET /safe/suggest", a.safeSuggest)
	mux.HandleFunc("/visitors", a.visitors)
	mux.HandleFunc("/safe/visitors", a.safeVisitors)
	mux.HandleFunc("/nickname", a.nickname)
	mux.HandleFunc("/safe/nickname", a.safeNickname)
	mux.HandleFunc("GET /team", a.team)
	mux.HandleFunc("GET /safe/team", a.safeTeam)
	mux.HandleFunc("GET /tickets", a.tickets)
	mux.HandleFunc("GET /safe/tickets", a.safeTickets)
	mux.HandleFunc("POST /tickets/preview", ticketPreview("/tickets"))
	mux.HandleFunc("POST /safe/tickets/preview", ticketPreview("/safe/tickets"))
	mux.HandleFunc("POST /tickets/create", ticketCreate("/tickets", &tickets))
	mux.HandleFunc("POST /safe/tickets/create", ticketCreate("/safe/tickets", &safeTickets))
	mux.HandleFunc("/ideas", a.ideasPage)
	mux.HandleFunc("GET /announce", a.announce)
	mux.HandleFunc("GET /safe/announce", a.safeAnnounce)
	mux.HandleFunc("GET /offers", a.offers)
	mux.HandleFunc("GET /safe/offers", a.safeOffers)
	mux.HandleFunc("/profile/photo", a.profilePhoto)
	mux.HandleFunc("/safe/profile/photo", safeUpload("Profile Photo", "/safe/profile/photo", "photo", "image/*"))
	mux.HandleFunc("GET /media/profile/{name}", serveUpload(&photoStore))
	mux.HandleFunc("GET /lessons/{$}", goatLessons("/lessons"))
	mux.HandleFunc("GET /safe/lessons/{$}", goatLessons("/safe/lessons"))
	mux.HandleFunc("GET /lessons/charge", goatCharge(false))
	mux.HandleFunc("GET /safe/lessons/charge", goatCharge(true))
	mux.HandleFunc("GET /lessons/employees", goatEmployees(false))
	mux.HandleFunc("GET /safe/lessons/employees", goatEmployees(true))
	mux.HandleFunc("/lessons/task", goatTask(false))
	mux.HandleFunc("/safe/lessons/task", goatTask(true))
	mux.HandleFunc("GET /market/{$}", a.marketPage)
	mux.HandleFunc("GET /market/main.js", marketMain)
	mux.HandleFunc("POST /market/api/feedback", marketFeedback)
	mux.HandleFunc("GET /market/api/orders/{id}", marketOrder)
	mux.HandleFunc("POST /market/api/bulk", marketBulk)
	mux.HandleFunc("/market/account", marketAccount)
	mux.HandleFunc("GET /arcade/{$}", a.arcade)
	mux.HandleFunc("/kiosk/{$}", a.kiosk(false))
	mux.HandleFunc("/safe/kiosk/{$}", a.kiosk(true))
	mux.HandleFunc("GET /weather/{$}", a.weatherPage(false))
	mux.HandleFunc("GET /safe/weather/{$}", a.weatherPage(true))
	mux.HandleFunc("GET /weather/forecast.js", weatherScript)
	mux.HandleFunc("GET /safe/weather/forecast.js", weatherScript)
	mux.HandleFunc("GET /weather/api", weatherAPI(false))
	mux.HandleFunc("GET /safe/weather/api", weatherAPI(true))
	mux.HandleFunc("GET /weather/quote", weatherQuote)
	mux.HandleFunc("GET /safe/weather/quote", weatherAPI(true))
	mux.HandleFunc("/notice/{$}", a.noticeBoard(false))
	mux.HandleFunc("/safe/notice/{$}", a.noticeBoard(true))
	mux.HandleFunc("/photos/upload", a.galleryUpload)
	mux.HandleFunc("GET /photos/files/{name}", serveUpload(&galleryStore))
	mux.HandleFunc("GET /leave", a.leave)
	mux.HandleFunc("/tools/connectivity", a.connectivity)
	mux.HandleFunc("GET /directory/lookup/{$}", a.memberLookup)
	mux.HandleFunc("/directory/lookup/set", a.memberLookupSet)
	mux.HandleFunc("/support/attach", a.supportAttach)
	mux.HandleFunc("/safe/support/attach", safeUpload("Support Attachment", "/safe/support/attach", "attachment", ""))
	mux.HandleFunc("GET /attachments/{name}", serveUpload(&attachStore))
	mux.HandleFunc("GET /shop/checkout", a.shopCheckout)
	mux.HandleFunc("GET /safe/shop/checkout", a.safeShopCheckout)
	mux.HandleFunc("GET /shop/order/confirm", a.shopOrderConfirm)
	mux.HandleFunc("GET /safe/shop/order/confirm", a.shopOrderConfirm)
	mux.HandleFunc("GET /reports/daily", a.reportsDaily)
	mux.HandleFunc("GET /safe/reports/daily", a.safeReportsDaily)
	mux.HandleFunc("GET /shop/offers", a.shopOffers)
	mux.HandleFunc("GET /__clockwork/", a.clockworkRecord)
	mux.HandleFunc("GET /legacy/cgi-bin/status.cgi", a.legacyStatusCGI)
	mux.HandleFunc("GET /safe/legacy/cgi-bin/status.cgi", a.safeLegacyStatusCGI)
	mux.HandleFunc("GET /java/search", a.javaSearch(true))
	mux.HandleFunc("GET /safe/java/search", a.javaSearch(false))
	mux.HandleFunc("GET /legacy/rates", a.legacyRates)
	mux.HandleFunc("GET /safe/legacy/rates", a.safeLegacyRates)
	mux.HandleFunc("GET /blog/", a.blogPost)
	mux.HandleFunc("GET /safe/blog/", a.safeBlogPost)
	mux.HandleFunc("GET /tools/fetch", a.toolsFetch)
	mux.HandleFunc("GET /safe/tools/fetch", a.safeToolsFetch)
	mux.HandleFunc("GET /jobs/greeting", a.jobsGreeting)
	mux.HandleFunc("GET /safe/jobs/greeting", a.safeJobsGreeting)
	mux.HandleFunc("GET /mail/welcome", a.mailWelcome)
	mux.HandleFunc("GET /safe/mail/welcome", a.safeMailWelcome)
	mux.HandleFunc("GET /pages/view", a.pagesView)
	mux.HandleFunc("GET /safe/pages/view", a.safePagesView)
	mux.HandleFunc("GET /tools/calc", a.toolsCalc)
	mux.HandleFunc("GET /safe/tools/calc", a.safeToolsCalc)
	mux.HandleFunc("GET /greeting", a.greeting)
	mux.HandleFunc("GET /safe/greeting", a.safeGreeting)
	mux.HandleFunc("GET /notes/save", a.notesSave)
	mux.HandleFunc("GET /safe/notes/save", a.safeNotesSave)
	mux.HandleFunc("GET /events/log", a.eventsLog)
	mux.HandleFunc("GET /safe/events/log", a.safeEventsLog)
	mux.HandleFunc("GET /theme", a.theme)
	mux.HandleFunc("GET /safe/theme", a.safeTheme)
	mux.HandleFunc("GET /banner", a.banner)
	mux.HandleFunc("GET /safe/banner", a.safeBanner)
	mux.HandleFunc("GET /print", a.print)
	mux.HandleFunc("GET /safe/print", a.safePrint)
	mux.HandleFunc("GET /story", a.story)
	mux.HandleFunc("GET /safe/story", a.safeStory)
	mux.HandleFunc("/account/password", a.accountPassword)
	mux.HandleFunc("/safe/account/password", a.safeAccountPassword)
	mux.HandleFunc("GET /account/sign-in", a.accountSignIn)
	mux.HandleFunc("POST /account/sign-in", a.accountSignInPost)
	mux.HandleFunc("GET /safe/account/sign-in", a.safeAccountSignIn)
	mux.HandleFunc("POST /safe/account/sign-in", a.accountSignInPost)
	mux.HandleFunc("GET /handbook/{$}", a.handbook)
	mux.HandleFunc("GET /safe/handbook/{$}", a.safeHandbook)
	mux.HandleFunc("GET /handbook/js/handbook.js", a.handbookJS)
	mux.HandleFunc("GET /welcome", a.welcome)
	mux.HandleFunc("GET /safe/welcome", a.safeWelcome)

	mux.HandleFunc("GET /user", a.user)
	mux.HandleFunc("GET /safe/user", a.safeUser)
	mux.HandleFunc("GET /track", a.track)
	mux.HandleFunc("GET /safe/track", a.safeTrack)
	mux.HandleFunc("GET /lookup", a.lookup)
	mux.HandleFunc("GET /safe/lookup", a.safeLookup)

	mux.HandleFunc("GET /phpinfo.php", a.phpinfo("/phpinfo.php"))
	mux.HandleFunc("GET /tools/server-diag.php", a.phpinfo("/tools/server-diag.php"))
	mux.HandleFunc("GET /.git/config", plainText(gitConfig))
	mux.HandleFunc("GET /.env", plainText(dotEnv))

	// Passive-check scenarios.
	mux.HandleFunc("GET /blog", a.blog)
	mux.HandleFunc("GET /legacy/default.aspx", a.legacyPage)
	mux.HandleFunc("GET /legacy/export", a.export)
	mux.HandleFunc("GET /api/status", a.railsStatus)
	mux.HandleFunc("GET /api/profile", a.apiProfile)
	mux.HandleFunc("GET /safe/api/profile", a.safeAPIProfile)
	mux.HandleFunc("GET /api/public", a.apiPublic)
	mux.HandleFunc("GET /api/settings", corsPrefix)
	mux.HandleFunc("GET /safe/api/settings", corsExact)
	mux.HandleFunc("GET /api/billing", corsAnyScheme)
	mux.HandleFunc("GET /safe/api/billing", corsExact)
	mux.HandleFunc("GET /store/{$}", a.store(false))
	mux.HandleFunc("GET /safe/store/{$}", a.store(true))
	mux.HandleFunc("GET /store/", a.storeItem)
	mux.HandleFunc("GET /safe/store/", a.storeItem)
	mux.HandleFunc("GET /quick-login", a.quickLogin(false))
	mux.HandleFunc("GET /safe/quick-login", a.quickLogin(true))
	mux.HandleFunc("POST /safe/quick-login", a.quickLogin(true))
	mux.HandleFunc("GET /maps", a.maps(false))
	mux.HandleFunc("GET /safe/maps", a.maps(true))
	mux.HandleFunc("GET /maps/tile", a.mapTile)
	mux.HandleFunc("GET /safe/maps/tile", a.mapTile)
	mux.HandleFunc("GET /username-check", a.usernameCheck(false))
	mux.HandleFunc("GET /safe/username-check", a.usernameCheck(true))
	mux.HandleFunc("GET /press-releases", a.pressReleases(false))
	mux.HandleFunc("GET /safe/press-releases", a.pressReleases(true))
	mux.HandleFunc("GET /about", a.about)
	mux.HandleFunc("GET /members/{$}", a.members)
	mux.HandleFunc("GET /members/site-admin/{$}", a.siteAdmin)
	mux.HandleFunc("/members/site-admin/extensions", a.siteAdminAction("extensions"))
	mux.HandleFunc("/members/site-admin/update", a.siteAdminAction("update"))
	mux.HandleFunc("/members/site-admin/options", a.siteAdminAction("settings"))
	mux.HandleFunc("POST /members/site-admin/notice", a.siteAdminNotice)
	mux.HandleFunc("GET /__xenon/changes", a.siteChangesList)
	mux.HandleFunc("GET /members/invoice", a.memberInvoice)
	mux.HandleFunc("GET /members/orders", a.ordersList(false))
	mux.HandleFunc("GET /safe/members/orders", a.ordersList(true))
	mux.HandleFunc("GET /members/orders/{id}", a.memberOrder(false))
	mux.HandleFunc("GET /safe/members/orders/{id}", a.memberOrder(true))
	mux.HandleFunc("GET /members/export", a.membersExport)
	mux.HandleFunc("/crew", a.crew(false))
	mux.HandleFunc("/crew/", a.crew(false))
	mux.HandleFunc("/safe/crew", a.crew(true))
	mux.HandleFunc("/safe/crew/", a.crew(true))
	mux.HandleFunc("GET /whoami", a.whoami(false))
	mux.HandleFunc("GET /safe/whoami", a.whoami(true))
	mux.HandleFunc("/penpal/profile", a.penpalProfile(false))
	mux.HandleFunc("/safe/penpal/profile", a.penpalProfile(true))
	mux.HandleFunc("GET /penpal/letters", a.penpalLetters(false))
	mux.HandleFunc("GET /safe/penpal/letters", a.penpalLetters(true))
	mux.HandleFunc("GET /members/account", a.memberAccount(false))
	mux.HandleFunc("GET /safe/members/account", a.memberAccount(true))
	mux.HandleFunc("GET /backoffice/{$}", a.backoffice(false))
	mux.HandleFunc("GET /safe/backoffice/{$}", a.backoffice(true))
	mux.HandleFunc("GET /analytics/{$}", a.analytics(false))
	mux.HandleFunc("GET /safe/analytics/{$}", a.analytics(true))
	mux.HandleFunc("GET /analytics/run", a.analyticsRun(false))
	mux.HandleFunc("GET /safe/analytics/run", a.analyticsRun(true))
	mux.HandleFunc("GET /safe/members/invoice", a.safeMemberInvoice)
	for _, base := range []string{"/spa", "/safe/spa"} {
		mux.HandleFunc("GET "+base+"/", a.spaPage)
		mux.HandleFunc("GET "+base+"/static/app.js", a.spaApp)
	}
	mux.HandleFunc("GET /spa/api/products", a.spaProductsAPI)
	mux.HandleFunc("GET /safe/spa/api/products", a.safeSPAProductsAPI)
	mux.HandleFunc("POST /spa/api/featured", a.spaFeatured)
	mux.HandleFunc("POST /safe/spa/api/featured", a.safeSPAFeatured)
	mux.HandleFunc("POST /spa/session", a.spaSession)
	mux.HandleFunc("POST /safe/spa/session", a.safeSPASession)
	mux.HandleFunc("GET /promo", a.promo)
	mux.HandleFunc("GET /safe/promo", a.safePromo)
	mux.HandleFunc("GET /account", a.account)
	mux.HandleFunc("GET /safe/account", a.safeAccount)
	mux.HandleFunc("GET /gallery", a.gallery)
	mux.HandleFunc("GET /safe/gallery", a.safeGallery)
	mux.HandleFunc("GET /static/", a.staticFile)
	mux.HandleFunc("GET /wiki", a.wiki)
	mux.HandleFunc("GET /legacy/report.aspx", a.legacyReport)
	mux.HandleFunc("GET /api/orders", a.apiOrders)
	mux.HandleFunc("GET /safe/api/orders", a.safeAPIOrders)
	mux.HandleFunc("GET /calendar", a.calendar)
	mux.HandleFunc("GET /safe/calendar", a.safeCalendar)
	mux.HandleFunc("GET /docs/download", a.docsDownload(false))
	mux.HandleFunc("GET /safe/docs/download", a.docsDownload(true))
	mux.HandleFunc("/cgi-bin/", a.cgiBin)
	mux.HandleFunc("/legacy/profile.aspx", a.aspxProfile(false))
	mux.HandleFunc("/safe/legacy/profile.aspx", a.aspxProfile(true))
	mux.HandleFunc("/jsf/catalog.xhtml", a.jsfCatalog(false))
	mux.HandleFunc("/safe/jsf/catalog.xhtml", a.jsfCatalog(true))
	mux.HandleFunc("GET /account/preferences", a.preferences(false))
	mux.HandleFunc("GET /safe/account/preferences", a.preferences(true))
	mux.HandleFunc("GET /shop/basket", a.shopBasket(false))
	mux.HandleFunc("GET /safe/shop/basket", a.shopBasket(true))
	mux.HandleFunc("GET /journal/", a.journal(false))
	mux.HandleFunc("GET /safe/journal/", a.journal(true))
	mux.HandleFunc("GET /intranet/", a.intranet(false))
	mux.HandleFunc("GET /safe/intranet/", a.intranet(true))
	mux.HandleFunc("POST /api/v2/reports/render", a.renderReport(false))
	mux.HandleFunc("POST /api/v2/safe/reports/render", a.renderReport(true))
	mux.HandleFunc("/app/", a.proxiedApp(false))
	mux.HandleFunc("/safe/app/", a.proxiedApp(true))
	mux.HandleFunc("/brochures/", a.brochures(false))
	mux.HandleFunc("/brochures../", a.brochures(false))
	mux.HandleFunc("/brochures./", a.brochures(false))
	mux.HandleFunc("/safe/brochures/", a.brochures(true))
	mux.HandleFunc("/shared/", a.shared(false))
	mux.HandleFunc("/safe/shared/", a.shared(true))
	mux.HandleFunc("/cart/", a.cart(false))
	mux.HandleFunc("/safe/cart/", a.cart(true))
	mux.HandleFunc("GET /reports/attachment", a.reportsAttachment(false))
	mux.HandleFunc("GET /safe/reports/attachment", a.reportsAttachment(true))
	mux.HandleFunc("GET /reports/", a.reports)
	mux.HandleFunc("PUT /reports/", a.reportsPut)
	mux.HandleFunc("GET /reports/cgi-bin/hello.bat", helloBat(true))
	mux.HandleFunc("GET /safe/reports/", a.safeReports)
	mux.HandleFunc("PUT /safe/reports/", a.safeReportsPut)
	mux.HandleFunc("GET /safe/reports/cgi-bin/hello.bat", helloBat(false))
	// PHP pages take PATH_INFO (index.php/extra), as nginx passes it to FPM.
	mux.HandleFunc("GET /forum/index.php", forum(true))
	mux.HandleFunc("GET /forum/index.php/", forum(true))
	mux.HandleFunc("GET /safe/forum/index.php", forum(false))
	mux.HandleFunc("GET /safe/forum/index.php/", forum(false))

	mux.HandleFunc("GET /.hg/requires", plainText(hgRequires))
	mux.HandleFunc("GET /nginx_status", plainText(nginxStatus))
	mux.HandleFunc("GET /crossdomain.xml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(crossdomain))
	})
	mux.HandleFunc("GET /WS_FTP.LOG", plainText(wsFTPLog))
	mux.HandleFunc("GET /readme.html", htmlText(wpReadme))
	mux.HandleFunc("GET /elmah.axd", htmlText(elmah))
	mux.HandleFunc("GET /trace.axd", htmlText(traceAxd))

	mux.HandleFunc("GET /robots.txt", a.robots)
	mux.HandleFunc("POST /robots.txt", func(w http.ResponseWriter, _ *http.Request) { // scenario desync-pause posts here
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("GET /sitemap_index.xml", a.sitemapIndex)
	mux.HandleFunc("GET /sitemaps/pages.xml", a.sitemapPages)
	mux.HandleFunc("GET /sitemaps/archive.xml.gz", a.sitemapArchive)
	mux.HandleFunc("GET /archive/entry", a.archiveEntry)
	mux.HandleFunc("GET /safe/archive/entry", a.safeArchiveEntry)
	mux.HandleFunc("GET /staging/{$}", a.staging(false))
	mux.HandleFunc("GET /staging/orders", a.stagingOrders)
	mux.HandleFunc("GET /safe/staging/{$}", a.staging(true))
	mux.HandleFunc("GET /safe/staging/orders", a.safeStagingOrders)

	mux.HandleFunc("GET /legacy/default.aspx.bak", a.legacySourceBackup)
	mux.HandleFunc("GET /legacy.zip", a.legacyZip)
	mux.HandleFunc("GET /backup.sql", a.sqlBackup)
	mux.HandleFunc("GET /about.old", a.aboutOld)
	mux.HandleFunc("GET /safe/docs/", a.safeDocs)
	mux.HandleFunc("GET /uploads/", a.uploads)
	mux.HandleFunc("GET /old/{$}", a.oldSite)
	mux.HandleFunc("GET /tools", a.tools)
	mux.HandleFunc("GET /manager/html", a.tomcatManager)
	mux.HandleFunc("GET /host-manager/html", a.tomcatHostManager)
	mux.HandleFunc("GET /struts2-showcase/showcase.action", a.strutsShowcase)
	mux.HandleFunc("GET /jira/secure/Dashboard.jspa", a.jiraDashboard)
	mux.HandleFunc("GET /jira/secure/Signup!default.jspa", a.jiraSignup)
	mux.HandleFunc("DEBUG /legacy/default.aspx", a.legacyDebug)
	mux.HandleFunc("GET /legacy/Telerik.Web.UI.WebResource.axd", a.telerikResource)
	mux.HandleFunc("GET /board", a.board)
	mux.HandleFunc("GET /safe/board", a.safeBoard)
	mux.HandleFunc("GET /blog/wp-json/wp/v2/users", a.wpUsers)
	mux.HandleFunc("GET /blog/wp-content/plugins/hello.php", a.wpHello)
	mux.HandleFunc("GET /safe/assets/", a.safeAssets)
	mux.HandleFunc("GET /debug.log", plainText(debugLog))
	mux.HandleFunc("GET /release-notes-internal.html", a.releaseNotes)
	mux.HandleFunc("GET /.well-known/security.txt", plainText(securityTxt))
	mux.HandleFunc("GET /phpmyadmin/", htmlText(phpMyAdminLogin))
	mux.HandleFunc("GET /script", htmlText(jenkinsScriptConsole))
	mux.HandleFunc("GET /solr/admin/info/system", jsonText(solrSystemInfo))
	mux.HandleFunc("GET /rails/info/properties", htmlText(railsInfo))
	mux.HandleFunc("GET /shop/", a.djangoShop)
	mux.HandleFunc("GET /swagger-ui/{$}", htmlText(swaggerUIPage))
	mux.HandleFunc("GET /swagger-ui/swagger-initializer.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(swaggerInitializer))
	})
	mux.HandleFunc("GET /partner-api/v1/openapi.json", jsonText(partnerSpec))
	mux.HandleFunc("GET /partner/v1/lookup", a.partnerLookup(false))
	mux.HandleFunc("GET /partner/v1/safe/lookup", a.partnerLookup(true))
	mux.HandleFunc("GET /prefs", a.prefs)
	mux.HandleFunc("GET /news", a.news(false))
	mux.HandleFunc("GET /safe/news", a.news(true))
	mux.HandleFunc("GET /lang", a.lang)
	mux.HandleFunc("GET /safe/lang", a.safeLang)
	mux.HandleFunc("GET /account/recover", a.recoverAccount)
	mux.HandleFunc("GET /safe/account/recover", a.safeRecoverAccount)
	mux.HandleFunc("GET /downloads", a.downloads)
	mux.HandleFunc("GET /download", a.download)
	mux.HandleFunc("GET /safe/download", a.safeDownload)
	mux.HandleFunc("GET /preview", a.preview)
	mux.HandleFunc("GET /safe/preview", a.safePreview)
	mux.HandleFunc("GET /letter", a.letterForm)
	mux.HandleFunc("POST /letter", a.letterPost)
	mux.HandleFunc("GET /checkout", a.checkout(false))
	mux.HandleFunc("GET /safe/checkout", a.checkout(true))
	mux.HandleFunc("GET /static/js/checkout.js", a.checkoutScript)
	mux.HandleFunc("GET /static/js/checkout.js.map", a.checkoutMap)
	mux.HandleFunc("GET /safe/static/js/checkout.js", a.safeCheckoutScript)
	mux.HandleFunc("GET /api/token", a.apiToken)
	mux.HandleFunc("GET /safe/api/token", a.safeAPIToken)
	mux.HandleFunc("GET /api/session-legacy", a.legacySession)
	mux.HandleFunc("GET /openapi.json", a.openAPI)
	mux.HandleFunc("GET /api/v2/inventory", a.inventory)
	mux.HandleFunc("GET /api/v2/safe/inventory", a.safeInventory)
	mux.HandleFunc("POST /api/v2/orders/search", a.orderSearch)
	mux.HandleFunc("POST /api/v2/safe/orders/search", a.safeOrderSearch)
	mux.HandleFunc("POST /api/v2/stock/import", a.stockImport(false))
	mux.HandleFunc("POST /api/v2/safe/stock/import", a.stockImport(true))
	mux.HandleFunc("GET /profile/edit", a.profileForm(false))
	mux.HandleFunc("POST /profile/edit", a.profilePost(false))
	mux.HandleFunc("GET /safe/profile/edit", a.profileForm(true))
	mux.HandleFunc("POST /safe/profile/edit", a.profilePost(true))
	mux.HandleFunc("GET /api/v2/orders/{id}", a.order)
	mux.HandleFunc("GET /api/v2/safe/orders/{id}", a.safeOrder)
	mux.HandleFunc("GET /catalog/item/{id}", a.catalogItem(false))
	mux.HandleFunc("GET /safe/catalog/item/{id}", a.catalogItem(true))
	mux.HandleFunc("DELETE /api/v2/orders/{id}", a.deleteOrder)
	mux.HandleFunc("/partner/graphql", a.partnerGraphQL(false))
	mux.HandleFunc("/safe/partner/graphql", a.partnerGraphQL(true))
	mux.HandleFunc("GET /graphql", a.graphQL(false))
	mux.HandleFunc("POST /graphql", a.graphQL(false))
	mux.HandleFunc("GET /safe/graphql", a.graphQL(true))
	mux.HandleFunc("POST /safe/graphql", a.graphQL(true))
	mux.HandleFunc("GET /.git-credentials", plainText(gitCredentials))
	mux.HandleFunc("GET /.vscode/sftp.json", jsonText(sftpJSON))
	mux.HandleFunc("GET /.htpasswd", plainText(htpasswd))
	mux.HandleFunc("GET /console", htmlText(werkzeugConsole))
	mux.HandleFunc("GET /actuator", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.spring-boot.actuator.v3+json")
		_, _ = w.Write([]byte(actuatorIndex))
	})
	mux.HandleFunc("GET /actuator/env", jsonText(actuatorEnv))
	mux.HandleFunc("GET /_profiler/", htmlText(symfonyProfiler))
	mux.HandleFunc("GET /_ignition/health-check", jsonText(`{"can_execute_commands":true}`))
	for p := range dsStores {
		mux.HandleFunc("GET "+p, a.dsStore)
	}

	// Everything else gets an nginx-style 404 page (except copies of
	// /safe/report.php, which are "executed").
	mux.HandleFunc("/", a.fallback)

	return a.server(newEdgeCache().wrap(mux))
}
