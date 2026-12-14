package xenon

import (
	"net/http"
)

const homeBody = `
<h1>Xenon Vulnerability Simulation Service</h1>
<p>
  Welcome to <strong>Xenon</strong>, a test service designed to simulate vulnerabilities in a safe and
  controlled environment. This application is used for testing security scanners and tools with
  realistic, but non-exploitable, responses.
</p>
<div class="notice">
  <strong>Notice:</strong> All vulnerabilities in this service are simulated. No real security risks
  exist, and no sensitive data is present.
</div>
<h2>Explore Xenon</h2>
<ul class="links">
  <li><a href="/login">Login Page</a></li>
  <li><a href="/app/">Customer App</a></li>
  <li><a href="/search">Search Page</a></li>
  <li><a href="/product?id=1">Product Catalog</a></li>
  <li><a href="/greet?name=guest">Greeting Page</a></li>
  <li><a href="/go?url=/blog">Outbound Link</a></li>
  <li><a href="/dom/welcome">Personal Welcome</a></li>
  <li><a href="/ping">Ping Page</a></li>
  <li><a href="/nosql/catalog?category=tools">Catalog</a></li>
  <li><a href="/quote?weight=12">Shipping Quote</a></li>
  <li><a href="/staff?name=alice">Staff Directory</a></li>
  <li><a href="/press/">Press</a></li>
  <li><a href="/notes?note=leave+at+door">Order Notes</a></li>
  <li><a href="/card-preview?greeting=Happy+birthday">Greeting Card</a></li>
  <li><a href="/nosql/login">Store Sign-in</a></li>
  <li><a href="/card?color=blue">Profile Card</a></li>
  <li><a href="/welcome?ref=home">Welcome Page</a></li>
  <li><a href="/vote?review=42">Review Votes</a></li>
  <li><a href="/suggest?term=widgets">Suggestions</a></li>
  <li><a href="/visitors">Visitor Book</a></li>
  <li><a href="/nickname">Your Nickname</a></li>
  <li><a href="/team">Team</a></li>
  <li><a href="/tickets">Support Tickets</a></li>
  <li><a href="/ideas">Ideas</a></li>
  <li><a href="/announce?msg=hello">Announcements</a></li>
  <li><a href="/offers?code=WELCOME">Offers</a></li>
  <li><a href="/profile/photo">Profile Photo</a></li>
  <li><a href="/support/attach">Support Attachment</a></li>
  <li><a href="/tools/calc?expr=6*7">Calculator</a></li>
  <li><a href="/jobs/greeting?name=World">Send a greeting card</a></li>
  <li><a href="/mail/welcome?name=Alice">Welcome email</a></li>
  <li><a href="/pages/view?page=home">Pages</a></li>
  <li><a href="/tools/fetch?url=https://partner.example/">Link preview</a></li>
  <li><a href="/legacy/rates">Exchange rates</a></li>
  <li><a href="/legacy/cgi-bin/status.cgi">Server status</a></li>
  <li><a href="/reports/daily">Daily report</a></li>
  <li><a href="/shop/checkout">Checkout</a></li>
  <li><a href="/shop/offers">Offers</a></li>
  <li><a href="/java/search?q=shoes">Product search</a></li>
  <li><a href="/blog/">Blog</a></li>
  <li><a href="/greeting?name=friend">Greeting</a></li>
  <li><a href="/notes/save?title=groceries">Save a Note</a></li>
  <li><a href="/events/log?name=signup">Log an Event</a></li>
  <li><a href="/theme?accent=teal">Theme Preview</a></li>
  <li><a href="/banner?bg=white">Announcement Banner</a></li>
  <li><a href="/print?stylesheet=/static/css/print-default.css">Printable Invoice</a></li>
  <li><a href="/story?back=/">Release Notes</a></li>
  <li><a href="/account/sign-in?continue=/account/sign-in">Account Sign-in</a></li>
  <li><a href="/account/password">Change Password</a></li>
  <li><a href="/handbook/?base=/handbook/">Employee Handbook</a></li>
  <li><a href="/user?name=alice">User Directory</a></li>
  <li><a href="/lookup?host=example.com">DNS Lookup</a></li>
  <li><a href="/blog">Blog</a></li>
  <li><a href="/about">About</a></li>
  <li><a href="/promo">Promotions</a></li>
  <li><a href="/members/">Members Area</a></li>
  <li><a href="/spa/">Widgets App</a></li>
  <li><a href="/account">My Account</a></li>
  <li><a href="/gallery">Gallery</a></li>
  <li><a href="/legacy/default.aspx">Legacy Portal</a></li>
  <li><a href="/wiki">Internal Wiki</a></li>
  <li><a href="/legacy/report.aspx">Legacy Report</a></li>
  <li><a href="/reports/embedded">Embedded Reports</a></li>
  <li><a href="/preferences">Preferences</a></li>
  <li><a href="/remember">Remember Me</a></li>
  <li><a href="/reset/done?token=7f3a9c2e41d8b605">Password Reset Done</a></li>
  <li><a href="/rsc/">Storefront</a></li>
  <li><a href="/spring/greeting?name=friend">Spring Greeting</a></li>
  <li><a href="/cards?name=friend">Greeting Cards</a></li>
  <li><a href="/dom/lang?lang=en">Language</a></li>
  <li><a href="/dom/theme">Theme</a></li>
  <li><a href="/dom/live?server=feed.xenon.invalid">Live Prices</a></li>
  <li><a href="/dom/region">Region</a></li>
  <li><a href="/dom/widget">Widget</a></li>
  <li><a href="/dom/filters?color=blue">Filters</a></li>
  <li><a href="/prefs/email">Email Preferences</a></li>
  <li><a href="/prefs/alerts">Alert Preferences</a></li>
  <li><a href="/notices/">Notifications</a></li>
  <li><a href="/soap/inventory.asmx">Inventory Service (SOAP)</a></li>
  <li><a href="/soap/catalog.asmx">Catalog Service (SOAP)</a></li>
  <li><a href="/api/orders">API: Orders</a></li>
  <li><a href="/calendar?month=5">Calendar</a></li>
  <li><a href="/legacy/export">Product Export (CSV)</a></li>
  <li><a href="/api/status">API Status</a></li>
  <li><a href="/api/profile">API: Profile</a></li>
  <li><a href="/api/public">API: Public Catalog</a></li>
  <li><a href="/tools">Internal Tools</a></li>
  <li><a href="/board">Message Board</a></li>
  <li><a href="/forum/index.php">Forum</a></li>
  <li><a href="/checkout">Checkout</a></li>
  <li><a href="/downloads">Downloads</a></li>
  <li><a href="/preview?name=friend">Card Preview</a></li>
  <li><a href="/letter">Letters</a></li>
  <li><a href="/lang?set=en">Language: English</a></li>
  <li><a href="/catalog/item/1001">Catalog: Blue Widget</a></li>
  <li><a href="/profile/edit">Edit Profile</a></li>
  <li><a href="/shop/">Shop (beta)</a></li>
  <li><a href="/swagger-ui/">API Explorer</a></li>
  <li><a href="/prefs">Preferences</a></li>
  <li><a href="/news">News</a></li>
  <li><a href="/account/recover">Recover Account</a></li>
  <li><a href="/api/token">API: Token</a></li>
  <li><a href="/api/session-legacy">API: Legacy Session</a></li>
  <li><a href="/api/settings">API: Settings</a></li>
  <li><a href="/api/billing">API: Billing</a></li>
  <li><a href="/store/">Store</a></li>
  <li><a href="/quick-login">Quick Sign-in</a></li>
  <li><a href="/maps">Store Locator</a></li>
  <li><a href="/username-check">Username Check</a></li>
  <li><a href="/press-releases">Press Releases</a></li>
  <li><a href="/partner/graphql">Partner GraphQL API</a></li>
  <li><a href="/cart/">Cart</a></li>
  <li><a href="/shared/readme.txt">Shared Folder</a></li>
  <li><a href="/brochures/brochure.txt">Brochure</a></li>
  <li><a href="/support/">Support Chat</a></li>
  <li><a href="/notifications/">Notifications</a></li>
  <li><a href="/board/">Team Board</a></li>
  <li><a href="/ticker/">Price Ticker</a></li>
  <li><a href="/wallet/">Wallet</a></li>
  <li><a href="/billing/">Billing</a></li>
  <li><a href="/rewards/">Rewards</a></li>
  <li><a href="/documents/">Documents</a></li>
  <li><a href="/legacy/profile.aspx">Profile (WebForms)</a></li>
  <li><a href="/jsf/catalog.xhtml">Catalog (JSF)</a></li>
  <li><a href="/account/preferences">Preferences</a></li>
  <li><a href="/shop/basket">Basket</a></li>
  <li><a href="/journal/">Journal</a></li>
  <li><a href="/intranet/">Intranet</a></li>
  <li><a href="/directory/people?q=and">People Search</a></li>
  <li><a href="/directory/profile?uid=alice">Staff Profile</a></li>
  <li><a href="/directory/login">Directory Sign-in</a></li>
  <li><a href="/console/login">Admin Console</a></li>
  <li><a href="/listing?sort=name">Listing</a></li>
  <li><a href="/widget">Widget</a></li>
  <li><a href="/welcome-card?name=friend">Welcome Card</a></li>
  <li><a href="/reports/export?name=report.csv">Export Report</a></li>
  <li><a href="/products/lookup?code=ab12">Product Lookup</a></li>
  <li><a href="/join">Join</a></li>
  <li><a href="/password/new?token=Xn7rT2kq9Lw4Hd8vPz3m">Choose a New Password</a></li>
  <li><a href="/benefits/enroll">Benefits Enrollment</a></li>
  <li><a href="/subscribe">Subscribe</a></li>
  <li><a href="/club/join">Join the Club</a></li>
  <li><a href="/club/password">Club: Change Password</a></li>
  <li><a href="/club/apply">Apply for Membership</a></li>
  <li><a href="/docs/download?file=handbook.txt">Employee Handbook</a></li>
  <li><a href="/reports/attachment?name=q3.txt">Q3 Summary</a></li>
  <li><a href="/photos/upload">Photo Upload</a></li>
  <li><a href="/leave?to=/blog/welcome">Visit the Blog</a></li>
  <li><a href="/tools/connectivity">Connectivity Check</a></li>
  <li><a href="/directory/lookup/">Member Lookup</a></li>
  <li><a href="/arcade/">Arcade</a></li>
  <li><a href="/kiosk/">Kiosk</a></li>
  <li><a href="/weather/">Weather</a></li>
  <li><a href="/notice/">Notice Board</a></li>
  <li><a href="/lessons/">Lessons</a></li>
  <li><a href="/goods/">Goods</a></li>
  <li><a href="/backoffice/">Back Office</a></li>
  <li><a href="/analytics/">Analytics</a></li>
  <li><a href="/penpal/profile">Pen Pals</a></li>
  <li><a href="/crew">Crew</a></li>
  <li><a href="/whoami">Your Connection</a></li>
</ul>
<h2>Safe Counterparts</h2>
<ul class="links">
  <li><a href="/safe/goods/">Goods (safe)</a></li>
  <li><a href="/safe/backoffice/">Back Office (safe)</a></li>
  <li><a href="/safe/analytics/">Analytics (safe)</a></li>
  <li><a href="/safe/penpal/profile">Pen Pals (safe)</a></li>
  <li><a href="/safe/crew">Crew (safe)</a></li>
  <li><a href="/safe/whoami">Your Connection (safe)</a></li>
  <li><a href="/safe/lessons/">Lessons (safe)</a></li>
  <li><a href="/safe/kiosk/">Kiosk (safe)</a></li>
  <li><a href="/safe/weather/">Weather (safe)</a></li>
  <li><a href="/safe/notice/">Notice Board (safe)</a></li>
  <li><a href="/safe/login">Login Page (safe)</a></li>
  <li><a href="/safe/search">Search Page (safe)</a></li>
  <li><a href="/safe/product?id=1">Product Catalog (safe)</a></li>
  <li><a href="/safe/greet?name=guest">Greeting Page (safe)</a></li>
  <li><a href="/safe/promo">Promotions (safe)</a></li>
  <li><a href="/safe/spa/">Widgets App (safe)</a></li>
  <li><a href="/safe/go?url=/blog">Outbound Link (safe)</a></li>
  <li><a href="/safe/dom/welcome">Personal Welcome (safe)</a></li>
  <li><a href="/safe/ping">Ping Page (safe)</a></li>
  <li><a href="/safe/nosql/catalog?category=tools">Catalog (safe)</a></li>
  <li><a href="/safe/quote?weight=12">Shipping Quote (safe)</a></li>
  <li><a href="/safe/staff?name=alice">Staff Directory (safe)</a></li>
  <li><a href="/safe/press/">Press (safe)</a></li>
  <li><a href="/safe/notes?note=leave+at+door">Order Notes (safe)</a></li>
  <li><a href="/safe/card-preview?greeting=Happy+birthday">Greeting Card (safe)</a></li>
  <li><a href="/safe/nosql/login">Store Sign-in (safe)</a></li>
  <li><a href="/safe/card?color=blue">Profile Card (safe)</a></li>
  <li><a href="/safe/welcome?ref=home">Welcome Page (safe)</a></li>
  <li><a href="/safe/vote?review=42">Review Votes (safe)</a></li>
  <li><a href="/safe/suggest?term=widgets">Suggestions (safe)</a></li>
  <li><a href="/safe/visitors">Visitor Book (safe)</a></li>
  <li><a href="/safe/nickname">Your Nickname (safe)</a></li>
  <li><a href="/safe/team">Team (safe)</a></li>
  <li><a href="/safe/tickets">Support Tickets (safe)</a></li>
  <li><a href="/safe/announce?msg=hello">Announcements (safe)</a></li>
  <li><a href="/safe/offers?code=WELCOME">Offers (safe)</a></li>
  <li><a href="/safe/profile/photo">Profile Photo (safe)</a></li>
  <li><a href="/safe/support/attach">Support Attachment (safe)</a></li>
  <li><a href="/safe/tools/calc?expr=6*7">Calculator (safe)</a></li>
  <li><a href="/safe/jobs/greeting?name=World">Send a greeting card (safe)</a></li>
  <li><a href="/safe/mail/welcome?name=Alice">Welcome email (safe)</a></li>
  <li><a href="/safe/pages/view?page=home">Pages (safe)</a></li>
  <li><a href="/safe/tools/fetch?url=https://partner.example/">Link preview (safe)</a></li>
  <li><a href="/safe/legacy/rates">Exchange rates (safe)</a></li>
  <li><a href="/safe/legacy/cgi-bin/status.cgi">Server status (safe)</a></li>
  <li><a href="/safe/reports/daily">Daily report (safe)</a></li>
  <li><a href="/safe/shop/checkout">Checkout (safe)</a></li>
  <li><a href="/safe/java/search?q=shoes">Product search (safe)</a></li>
  <li><a href="/safe/blog/">Blog (safe)</a></li>
  <li><a href="/safe/greeting?name=friend">Greeting (safe)</a></li>
  <li><a href="/safe/notes/save?title=groceries">Save a Note (safe)</a></li>
  <li><a href="/safe/events/log?name=signup">Log an Event (safe)</a></li>
  <li><a href="/safe/theme?accent=teal">Theme Preview (safe)</a></li>
  <li><a href="/safe/banner?bg=white">Announcement Banner (safe)</a></li>
  <li><a href="/safe/print?style=default">Printable Invoice (safe)</a></li>
  <li><a href="/safe/story?back=/">Release Notes (safe)</a></li>
  <li><a href="/safe/account/sign-in?continue=/">Account Sign-in (safe)</a></li>
  <li><a href="/safe/account/password">Change Password (safe)</a></li>
  <li><a href="/safe/handbook/">Employee Handbook (safe)</a></li>
  <li><a href="/safe/user?name=alice">User Directory (safe)</a></li>
  <li><a href="/safe/lookup?host=example.com">DNS Lookup (safe)</a></li>
  <li><a href="/safe/account">My Account (safe)</a></li>
  <li><a href="/safe/gallery">Gallery (safe)</a></li>
  <li><a href="/safe/api/profile">API: Profile (safe)</a></li>
  <li><a href="/safe/api/orders">API: Orders (safe)</a></li>
  <li><a href="/safe/calendar?month=5">Calendar (safe)</a></li>
  <li><a href="/safe/report.php">Quarterly Report (safe)</a></li>
  <li><a href="/safe/docs/guide.php">User Guide (safe)</a></li>
  <li><a href="/safe/assets/readme.html">Assets Readme (safe)</a></li>
  <li><a href="/safe/board">Message Board (safe)</a></li>
  <li><a href="/safe/forum/index.php">Forum (safe)</a></li>
  <li><a href="/safe/reports/q3">Q3 Report (safe)</a></li>
  <li><a href="/safe/graphql">GraphQL API (safe)</a></li>
  <li><a href="/safe/partner/graphql">Partner GraphQL API (safe)</a></li>
  <li><a href="/safe/cart/">Cart (safe)</a></li>
  <li><a href="/safe/shared/readme.txt">Shared Folder (safe)</a></li>
  <li><a href="/safe/brochures/brochure.txt">Brochure (safe)</a></li>
  <li><a href="/safe/support/">Support Chat (safe)</a></li>
  <li><a href="/safe/notifications/">Notifications (safe)</a></li>
  <li><a href="/safe/wallet/">Wallet (safe)</a></li>
  <li><a href="/safe/billing/">Billing (safe)</a></li>
  <li><a href="/safe/rewards/">Rewards (safe)</a></li>
  <li><a href="/safe/documents/">Documents (safe)</a></li>
  <li><a href="/safe/legacy/profile.aspx">Profile (WebForms, safe)</a></li>
  <li><a href="/safe/jsf/catalog.xhtml">Catalog (JSF, safe)</a></li>
  <li><a href="/safe/account/preferences">Preferences (safe)</a></li>
  <li><a href="/safe/shop/basket">Basket (safe)</a></li>
  <li><a href="/safe/journal/">Journal (safe)</a></li>
  <li><a href="/safe/intranet/">Intranet (safe)</a></li>
  <li><a href="/safe/directory/people?q=and">People Search (safe)</a></li>
  <li><a href="/safe/directory/profile?uid=alice">Staff Profile (safe)</a></li>
  <li><a href="/safe/directory/login">Directory Sign-in (safe)</a></li>
  <li><a href="/safe/console/login">Admin Console (safe)</a></li>
  <li><a href="/safe/listing?sort=name">Listing (safe)</a></li>
  <li><a href="/safe/widget">Widget (safe)</a></li>
  <li><a href="/safe/welcome-card?name=friend">Welcome Card (safe)</a></li>
  <li><a href="/safe/reports/export?name=report.csv">Export Report (safe)</a></li>
  <li><a href="/safe/products/lookup?code=ab12">Product Lookup (safe)</a></li>
  <li><a href="/safe/join">Join (safe)</a></li>
  <li><a href="/safe/password/new?token=Xn7rT2kq9Lw4Hd8vPz3m">Choose a New Password (safe)</a></li>
  <li><a href="/safe/benefits/enroll">Benefits Enrollment (safe)</a></li>
  <li><a href="/safe/subscribe">Subscribe (safe)</a></li>
  <li><a href="/safe/club/join">Join the Club (safe)</a></li>
  <li><a href="/safe/club/password">Club: Change Password (safe)</a></li>
  <li><a href="/safe/club/apply">Apply for Membership (safe)</a></li>
  <li><a href="/safe/app/">Customer App (safe)</a></li>
  <li><a href="/safe/docs/download?file=handbook.txt">Employee Handbook (safe)</a></li>
  <li><a href="/safe/reports/attachment?name=q3.txt">Q3 Summary (safe)</a></li>
  <li><a href="/safe/checkout">Checkout (safe)</a></li>
  <li><a href="/safe/preview?name=friend">Card Preview (safe)</a></li>
  <li><a href="/safe/lang?set=en">Language: English (safe)</a></li>
  <li><a href="/safe/catalog/item/1001">Catalog: Blue Widget (safe)</a></li>
  <li><a href="/safe/profile/edit">Edit Profile (safe)</a></li>
  <li><a href="/safe/news">News (safe)</a></li>
  <li><a href="/safe/account/recover">Recover Account (safe)</a></li>
  <li><a href="/safe/api/token">API: Token (safe)</a></li>
  <li><a href="/safe/reports/embedded">Embedded Reports (safe)</a></li>
  <li><a href="/safe/preferences">Preferences (safe)</a></li>
  <li><a href="/safe/remember">Remember Me (safe)</a></li>
  <li><a href="/safe/reset/done?token=7f3a9c2e41d8b605">Password Reset Done (safe)</a></li>
  <li><a href="/safe/rsc/">Storefront (safe)</a></li>
  <li><a href="/safe/spring/greeting?name=friend">Spring Greeting (safe)</a></li>
  <li><a href="/safe/cards?name=friend">Greeting Cards (safe)</a></li>
  <li><a href="/safe/dom/lang?lang=en">Language (safe)</a></li>
  <li><a href="/safe/dom/widget">Widget (safe)</a></li>
  <li><a href="/safe/dom/filters?color=blue">Filters (safe)</a></li>
  <li><a href="/safe/api/settings">API: Settings (safe)</a></li>
  <li><a href="/safe/api/billing">API: Billing (safe)</a></li>
  <li><a href="/safe/store/">Store (safe)</a></li>
  <li><a href="/safe/quick-login">Quick Sign-in (safe)</a></li>
  <li><a href="/safe/maps">Store Locator (safe)</a></li>
  <li><a href="/safe/username-check">Username Check (safe)</a></li>
  <li><a href="/safe/press-releases">Press Releases (safe)</a></li>
  <li><a href="/safe/prefs/email">Email Preferences (safe)</a></li>
  <li><a href="/safe/notices/">Notifications (safe)</a></li>
  <li><a href="/safe/soap/inventory.asmx">Inventory Service (SOAP, safe)</a></li>
  <li><a href="/safe/soap/catalog.asmx">Catalog Service (SOAP, safe)</a></li>
</ul>
<img src="/track?ref=home" alt="" width="1" height="1">
<img src="/safe/track?ref=home" alt="" width="1" height="1">
`

// home renders the index and sets cookies covering combinations of security
// attributes (scenario cookie-flags).
func (a *app) home(w http.ResponseWriter, _ *http.Request) {
	for _, c := range demoCookies() {
		http.SetCookie(w, c)
	}
	render(w, http.StatusOK, "Xenon Vulnerability Simulation Service", homeBody)
}

//nolint:gosec // insecure cookie attributes are the point of this scenario
func demoCookies() []*http.Cookie {
	strong := func(name, value string, ss http.SameSite) *http.Cookie {
		return &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: ss}
	}
	expiring := strong("expiring_cookie", "expiring_value", http.SameSiteLaxMode)
	expiring.MaxAge = 3600
	domain := strong("domain_cookie", "domain_value", http.SameSiteLaxMode)
	domain.Domain = "xenon.example.com"

	return []*http.Cookie{
		{Name: "bare_cookie", Value: "bare_value", Path: "/"},
		{Name: "httponly_cookie", Value: "httponly_value", Path: "/", HttpOnly: true},
		{Name: "secure_cookie", Value: "secure_value", Path: "/", Secure: true},
		{Name: "secure_httponly_cookie", Value: "secure_httponly_value", Path: "/", Secure: true, HttpOnly: true},
		strong("lax_cookie", "lax_value", http.SameSiteLaxMode),
		strong("strict_cookie", "strict_value", http.SameSiteStrictMode),
		strong("none_cookie", "none_value", http.SameSiteNoneMode),
		expiring,
		strong("path_cookie", "path_value", http.SameSiteLaxMode),
		domain,
	}
}
