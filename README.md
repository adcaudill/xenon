# Xenon

Xenon is a web application that **simulates** security vulnerabilities, for
testing security scanners such as [yawast2](https://github.com/adcaudill/yawast2)
and [yawast-ng](https://github.com/adcaudill/yawast-ng).

Responses look like the real thing (genuine MySQL error messages, shell
command output, timing differences between known and unknown users), but
nothing is executed, queried, or stored. There is no database, no shell, and
no data. The one scenario that reflects input unencoded (XSS) is served with a
Content-Security-Policy that blocks all scripts.

Most vulnerable scenarios have a **safe twin** under `/safe/` that implements
the same feature correctly. A scanner should flag the vulnerable version and
stay quiet on the twin, so false positives get tested as well as detections.

## Scenarios

| ID | Path | Class | Safe twin |
|----|------|-------|-----------|
| `cookie-flags` | `GET /` | Cookies missing Secure / HttpOnly / SameSite (ten combinations) | |
| `sqli-error-search` | `POST /search` (`query`) | SQL injection, error-based (string context; `''` is a valid escape) | `/safe/search` |
| `sqli-product` | `GET /product?id=` | SQL injection, numeric context: error, boolean (`AND 1=1` / `AND 1=2`), time (`SLEEP(n)`) | `/safe/product` |
| `sqli-blind-user` | `GET /user?name=` | Blind SQL injection, string context: errors swallowed; boolean and time only | `/safe/user` |
| `sqli-time-track` | `GET /track?ref=` | Blind SQL injection in an `INSERT` (tracking pixel): constant response, time only; only syntactically valid payloads run | `/safe/track` |
| `xss-reflected-greet` | `GET /greet?name=` | Reflected XSS, HTML text context | `/safe/greet` |
| `open-redirect` | `GET /go?url=` | Open redirect (Location header, including `//host` and `/\host`); absolute URLs are followed only to reserved test domains | `/safe/go` |
| `spa-sqli-api-query` | `GET /spa/api/products?category=` (called by `/spa/`) | SQL injection in a JSON API the app calls; needs the app's `X-Widgets-Client` header | `/safe/spa/api/products` |
| `spa-sqli-api-json` | `POST /spa/api/featured` (`filter.limit`) | SQL injection through a JSON body field | `/safe/spa/api/featured` |
| `spa-user-enum` | `POST /spa/session` (form rendered by `/spa/`) | User enumeration behind a client-rendered app: the sign-in form exists only after the app's script runs | `/safe/spa/` |
| `session-expiry` | `/members/` (with `Options.SessionRequests` / `-session-requests`) | Sessions end after that many members-area requests, which then redirect to `/login`: the scanner must sign in again | |
| `members-sqli` | `GET /members/invoice?id=` | SQL injection in the members area, which needs a session from `/login` (an authenticated scan) | `/safe/members/invoice` |
| `session-fixation`, `session-logout` | `/xenon-portal/login`, `/xenon-portal/logout` (not linked) | A portal whose sign-in keeps the anonymous session ID (`portal_sid`), and whose Sign out link clears the cookie but leaves the session valid on the server | `/safe/xenon-portal/` (new ID at sign-in; sign-out, a POST form, ends the session) |
| `jwt-signature-unverified`, `jwt-none-accepted`, `jwt-jwk-trusted`, `jwt-kid-traversal` | `/xenon-jwt/api/me`, `/legacy`, `/keys`, `/files` (not linked; start at `/xenon-jwt/`, token from `/xenon-jwt/token`) | Bearer-token APIs that skip the signature check, accept `alg: none`, trust a key embedded in the token, or take an empty key when `kid` resolves to `/dev/null` (simulated; nothing is read from disk) | `/safe/xenon-jwt/api/me` |
| `phpinfo-linked` | `GET /tools/server-diag.php` (linked from `/tools`) | A phpinfo() page under a name no wordlist would guess | |
| `csp-weak` | `GET /promo` | Weak CSP: `'unsafe-inline'`, an allowlisted CDN hosting AngularJS, an unquoted `self` | `/safe/promo` (nonce, `'strict-dynamic'`) |
| `dom-xss` | `GET /dom/welcome#name` | DOM-based XSS: the fragment written with `innerHTML`; a hash-based CSP keeps injected markup from running | `/safe/dom/welcome` |
| `xss-reflected-attr` | `GET /card?color=` | Reflected XSS, double-quoted attribute (`<>` encoded, quotes not) | `/safe/card` |
| `xss-reflected-script` | `GET /welcome?ref=` | Reflected XSS, JavaScript string (quotes escaped, `</script>` not) | `/safe/welcome` |
| `cmdi-ping` | `POST /ping` (`target`) | OS command injection with simulated output (`; \| & && \|\| $() \``, shell quoting, `id`, `cat /etc/passwd`, `echo`, `sleep n`, ...) | `/safe/ping` |
| `cmdi-blind-lookup` | `GET /lookup?host=` | Blind OS command injection: output discarded, `sleep n` only | `/safe/lookup` |
| `user-enum-login-timing` | `POST /login` | Timing side-channel on known usernames; session cookie without Secure | `/safe/login` |
| `user-enum-reset` | `POST /reset` | Account enumeration by message and timing | `/safe/reset` |
| `phpinfo` | `GET /phpinfo.php` | `phpinfo()` exposure with `X-Powered-By: PHP/5.0.4` (not linked) | |
| `git-config-exposed` | `GET /.git/config` | Git metadata exposed (not linked) | |
| `env-exposed` | `GET /.env` | Environment file with fake credentials (not linked) | |
| `sqli-robots-staging` | `GET /staging/orders?ref=` | SQL injection, error-based, in a staging area named only by a robots.txt `Disallow` rule (not linked) | `/safe/staging/orders` |
| `xss-sitemap-archive` | `GET /archive/entry?title=` | Reflected XSS on a page listed only in the gzip sitemap (not linked) | `/safe/archive/entry` |
| `crlf-lang` | `GET /lang?set=` | CRLF injection: the value goes into `Content-Language` with its line breaks, and lines after a break become headers (simulated) | `/safe/lang` |
| `host-header-recover` | `GET /account/recover` | The password reset link is built from `X-Forwarded-Host`, or `Host` | `/safe/account/recover` |
| `path-sqli-item` | `GET /catalog/item/{id}` | SQL injection in a path segment (an id in the path, not the query) | `/safe/catalog/item/{id}` |
| `api-sqli-openapi-path` | `GET /api/v2/orders/{orderId}` | SQL injection in an API path parameter, known from the OpenAPI document (numeric context) | `/api/v2/safe/orders/{orderId}` |
| `multipart-sqli` | `POST /profile/edit` (`display_name`) | SQL injection in a multipart/form-data form (it has a file input); the endpoint refuses other encodings | `/safe/profile/edit` |
| `xxe-stock-import`, `api-sqli-openapi-xml` | `POST /api/v2/stock/import` (XML, in the OpenAPI document) | XML external entities (simulated: `file:///etc/passwd` expands to a fake file) and SQL injection in the `sku` element | `/api/v2/safe/stock/import` (refuses DOCTYPEs) |
| `xxe-content-type` | `POST /api/v2/orders/search` | A JSON API that also parses XML, with external entities | |
| `traversal-download` | `GET /download?file=` | Path traversal: the name is joined to the downloads directory unchecked; `../` reaches a fake `/etc/passwd` (files come from a map) | `/safe/download` |
| `ssti-preview` | `GET /preview?name=` | Template injection, Jinja2 syntax (`{{ a*b }}`; only integer products are evaluated) | `/safe/preview` |
| `ssti-letter` | `POST /letter` (`greeting`) | Template injection, FreeMarker syntax (`${a*b}`) | |
| `ssti-jinja-blind-oob` | `GET /mail/welcome?name=` | Template injection, blind: a Jinja2 template built from the name and rendered into an email nothing shows; Jinja2's way to `socket.gethostbyname` is reported through `Options.Lookup` | `/safe/mail/welcome` |
| `code-injection-php-blind-oob` | `GET /jobs/greeting?name=` | PHP code injection, blind: a background job's `eval` of a single-quoted string; `'.gethostbyname('host').'` is reported through `Options.Lookup` | `/safe/jobs/greeting` |
| `open-proxy` | `GET http://example.com/`, `CONNECT example.com:80` | Server-wide (`Options.Proxy`; `-proxy`, on by default in `cmd/xenon`) open forward proxy: absolute URLs and CONNECT tunnels answered from canned pages (example.com, info.cern.ch, a fake metadata index); other hosts go to `Options.Lookup` (simulated; nothing is fetched) | – |
| `host-routing` | `Host: example.com` | Server-wide (`Options.Proxy`) routing by Host: example.com, info.cern.ch, and 169.254.169.254 answered from canned pages (simulated) | – |
| `payment-page-unprotected` | `GET /shop/checkout` | Card fields; a tag manager without SRI; no CSP | `/safe/shop/checkout` (Stripe's embedded form, a strict CSP) |
| `card-code-in-url` | `GET /shop/order/confirm?cvv=` | A link carrying a card security code (made up) | – |
| `debug-chromelogger` | `GET /reports/daily` | A debug log (made up) in an `X-ChromeLogger-Data` header | `/safe/reports/daily` |
| `debug-clockwork` | `GET /shop/offers`, `/__clockwork/<id>` | Clockwork's `X-Clockwork-Id`, and its stored record readable by that ID (made up) | – |
| `shellshock-cgi` | `GET /legacy/cgi-bin/status.cgi`, any header | Shellshock: `() { :; }; echo yw$((a*b))` answered with the product; a lookup's host goes to `Options.Lookup` (simulated; nothing runs) | `/safe/legacy/cgi-bin/status.cgi` |
| `text4shell` | `GET /java/search?q=` | Text4Shell: a `${url:UTF-8:http://host/}` or `${dns:…}` lookup's host goes to `Options.Lookup` (simulated) | `/safe/java/search` |
| `httpoxy` | `GET /legacy/rates`, `Proxy:` | A CGI page whose client takes the Proxy header as HTTP_PROXY: its host goes to `Options.Lookup` (simulated) | `/safe/legacy/rates` |
| `ssrf-header-referer` | `GET /blog/`, `Referer:` | A link checker fetching the Referer: its host goes to `Options.Lookup` (simulated) | `/safe/blog/` |
| `ssrf-inband-preview` | `GET /tools/fetch?url=` | In-band SSRF: a link preview showing what the URL returned, answered from xenon itself: its own pages (its host or the loopback address, any port), a fake metadata index at `169.254.169.254`, the fake `/etc/passwd` by `file:` (simulated; nothing leaves the process) | `/safe/tools/fetch` |
| `rfi-pages` | `GET /pages/view?page=` | Remote file inclusion: `include($page)` with `allow_url_include` on; a `data:` URL (plain or base64) holding `<?php echo strrev('...'); ?>` shows the string reversed (simulated) | `/safe/pages/view` |
| `api-sqli-openapi-query` | `GET /api/v2/inventory?sku=` | SQL injection in an API known only from its OpenAPI document (`/openapi.json`, scenario `openapi-spec`; `$ref` parameters, a server URL) | `/api/v2/safe/inventory` |
| `api-sqli-openapi-json` | `POST /api/v2/orders/search` (`customer.email`) | SQL injection through a JSON body described by `$ref` schemas in the OpenAPI document | `/api/v2/safe/orders/search` |
| `graphql-sqli` | `POST /graphql`, `product(name:)` | SQL injection in a GraphQL argument, known only from introspection (scenario `graphql-introspection`); errors come back as GraphQL errors; mutations are refused | `safeProduct(name:)`; `/safe/graphql` refuses introspection |

### Passive and configuration scenarios

| ID | Path | What it exercises | Safe twin |
|----|------|-------------------|-----------|
| `security-headers-missing` | `GET /` | No X-Frame-Options, X-Content-Type-Options, CSP, Referrer-Policy, Permissions-Policy, or HSTS | |
| `header-disclosure-proxy` | `GET /blog` | `X-Pingback`, `Via` (Varnish), `X-Backend-Server` | |
| `header-disclosure-aspnet` | `GET /legacy/default.aspx` | `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Powered-By: ASP.NET` | |
| `header-disclosure-runtime` | `GET /api/status` | Rails `X-Runtime` | |
| `header-legacy-misconfig` | `GET /legacy/default.aspx` | Conflicting `X-Frame-Options` (incl. obsolete `ALLOW-FROM`), `X-XSS-Protection`, `text/html` without charset | |
| `header-content-type-missing` | `GET /legacy/export` | No `Content-Type` | |
| `cookie-legacy` | `GET /legacy/default.aspx` | BIG-IP cookie encoding 10.1.1.100:80; NetScaler `NSC_` cookie encoding 10.15.204.104:80; `SameSite=None` without `Secure` | |
| `cache-session-public` | `GET /account` | Session cookie with `Cache-Control: public` | `/safe/account` |
| `cors-reflected` | `GET /api/profile` | Any `Origin` reflected with credentials | `/safe/api/profile` |
| `cors-wildcard` | `GET /api/public` | `Access-Control-Allow-Origin: *` | |
| `desync-pause` | `POST /robots.txt` (plain HTTP, `DesyncListener`) | Pause-based desync: a body that doesn't come within 2s gets the front end's 405, the connection kept open (CVE-2022-23959) | |
| `smuggling-cl-te` | `POST /` (plain HTTP, `DesyncListener`) | HTTP request smuggling, CL.TE: `Transfer-Encoding:\x0bchunked` framed by Content-Length at the front, by chunks behind it (CVE-2019-18277); a body cut mid-chunk gets a 504 after the timeout | |
| `wcd-matrix-delimiter` | `GET /wallet/balance` | Web cache deception: `/wallet/balance;x.css` is the page (Spring's `;`), and the edge cache stores static extensions ignoring the origin's headers | `/safe/wallet/balance` (no-store, honored) |
| `wcd-path-info` | `GET /billing/statement.php` | Web cache deception: `/billing/statement.php/x.css` is the page (PATH_INFO) | `/safe/billing/statement.php` (404 for more path) |
| `wcd-format-extension` | `GET /rewards/summary` | Web cache deception: `/rewards/summary.css` is the page (a Rails action without `respond_to`); the cache keys on the query string | `/safe/rewards/summary` (406 for other formats) |
| `wcd-static-normalization` | `GET /documents/inbox` | Web cache deception: a cache rule for `/media/` matched on the raw URL, and a web server that resolves `/media/x/..%2f..%2fdocuments/inbox` | `/safe/documents/inbox` (`Vary: Cookie`) |
| `cswsh-support-chat` | `GET /support/live` (WebSocket) | Cross-site WebSocket hijacking: a cookie session (no SameSite) and no origin check | `/safe/support/live` (403 for other origins) |
| `cswsh-notifications-prefix` | `GET /notifications/live` (WebSocket) | Origin checked with a prefix match, so `<site>.attacker.example` gets through | `/safe/notifications/live` (101, then close 1008) |
| `cswsh-board-lax` | `GET /board/live` (WebSocket) | No origin check, but the session cookie is `SameSite=Lax` (subdomains only) | |
| `websocket-origin-not-checked` | `GET /ticker/live` (WebSocket) | A public feed that accepts any origin, with no session | |
| `internal-ip` | `GET /about` | 10.0.4.12 in an HTML comment | |
| `mixed-content` | `GET /gallery` | `http://` script and image (over HTTPS), cross-origin script without SRI | `/safe/gallery` |
| `trace-enabled`, `options-methods`, `webdav-enabled` | any path | TRACE echo, `Allow`/`Public` with risky methods, PROPFIND 207 | |
| `tls-upgrade` | any path | `Upgrade: TLS/1.0` with `Connection: Upgrade` gets 101 Switching Protocols (RFC 2817, Opossum's precondition); the connection then closes | |
| `backup-source`, `backup-copy`, `backup-archive`, `backup-sql-dump` | `/legacy/default.aspx.bak`, `/about.old`, `/legacy.zip`, `/backup.sql` | Backups: ASP.NET source with a (fake) connection string, an older copy of a page, a zip of `/legacy/`, a mysqldump (not linked) | `/safe/report.php.bak` (copies "executed" as the page), `/safe/docs/` (soft 404 echoing the path) |
| `tomcat-manager` | `GET /manager/html` | Tomcat Manager login (401) reachable remotely | `/host-manager/html` (403: remote access refused) |
| `tomcat-manager-password` | `GET /manager/html` | The Manager accepts `tomcat` / `s3cret`; five failures lock a user, like Tomcat's LockOutRealm | |
| `tomcat-version-probes` | unknown verbs, `Accept: application/pkcs8` | Tomcat 9.0.31's default 501 and 406 pages | |
| `tomcat-put-rce` | `PUT /reports/<name>.jsp/` | Tomcat stores the JSP and "runs" a scanner's print-a-reversed-string probe (CVE-2017-12617) | `/safe/reports/` (read-only, 403) |
| `tomcat-cgi-rce` | `GET /reports/cgi-bin/hello.bat?&ver` | Batch CGI prints a Windows version, as if `ver` ran (CVE-2019-0232) | `/safe/reports/cgi-bin/hello.bat` |
| `php-fpm-cve-2019-11043` | `GET /forum/index.php/PHP%0A...?<1765-1775 bytes>` | nginx + PHP-FPM 502 at the crash lengths (CVE-2019-11043) | `/safe/forum/index.php` |
| `struts-sample` | `GET /struts2-showcase/showcase.action` | Struts 2 showcase deployed | |
| `jira-detected`, `jira-signup` | `GET /jira/secure/Dashboard.jspa`, `/jira/secure/Signup!default.jspa` | Jira 7.13.0 with public sign-up | |
| `aspnet-debug`, `aspnet-handlers` | `DEBUG /legacy/default.aspx`, `/legacy/*.rem` | ASP.NET debugging enabled; .NET Remoting handlers mapped | |
| `telerik-rau` | `/legacy/Telerik.Web.UI.WebResource.axd?type=rau` | Telerik RadAsyncUpload handler enabled | |
| `rails-cve-2019-5418` | `GET /board` with `Accept: ../../etc/passwd{{` | Rails file disclosure (a fake passwd file) | `/safe/board` |
| `wordpress-user-enum`, `wordpress-path-disclosure` | `/blog/wp-json/wp/v2/users`, `/blog/wp-content/plugins/hello.php` | WordPress (under /blog/) lists users; a plugin file shows the install path | |
| `waf-cloudflare` | `GET /gallery` | Cloudflare `Server` and `CF-RAY` headers | |
| `ds-store-root`, `ds-store-nested`, `ds-store-crawled` | `/.DS_Store`, `/admin-old/.DS_Store`, `/legacy/.DS_Store` | Finder metadata listing file names: the root's names an unlinked page and a folder whose own `.DS_Store` is reachable only by following it; `/legacy/` is a crawled directory | |
| `wordlist-file`, `wordlist-dir` | `/debug.log`, `/old/` | Unlinked content found by common-file and common-directory wordlists | |
| `dir-listing-apache`, `dir-listing-nginx` | `/static/js/`, `/uploads/` | Directory listings: Apache index of a linked script's directory; nginx autoindex of an unlinked directory, found only by the directory wordlist | `/safe/assets/` (403; readme mentions "Index of" in prose) |
| `sitemap` | `GET /robots.txt`, `/sitemap_index.xml` | `Sitemap:` directive to an index listing a plain and a gzip sitemap; a second directive points at another host (`cdn.xenon.invalid`) and must not be fetched | |
| `error-page-version` | unknown paths | nginx default 404 page with `nginx/1.14.0 (Ubuntu)` | |
| `secret-in-script`, `source-map` | `/static/js/checkout.js` (loaded by `/checkout`), `checkout.js.map` | A (fake) payment secret key and a Maps key in a script; its source map holds the original source, with a (fake) token in a comment. Credentials are assembled at run time | `/safe/checkout` (publishable key only, no map) |
| `jwt-weak-secret`, `jwt-alg-none` | `/api/token`, `/api/session-legacy` | JWTs in JSON responses: HS256 signed with `secret` and no `exp`; unsigned (`alg: none`) | `/safe/api/token` (random secret, `exp`) |
| `admin-phpmyadmin`, `jenkins-script-console`, `solr-admin`, `rails-info` | `/phpmyadmin/`, `/script`, `/solr/admin/info/system`, `/rails/info/properties` | Administration consoles and development pages (static; nothing runs) | |
| `django-debug` | `/shop/` (linked) | Django's debug 404 page (`DEBUG = True`) | |
| `security-txt-expired` | `/.well-known/security.txt` | security.txt whose Expires is in the past | |
| `swagger-ui-spec`, `api-sqli-swagger-ui` | `/swagger-ui/` (linked), `GET /partner/v1/lookup?ref=` | Swagger UI whose initializer names an OpenAPI document no probe guesses; SQL injection in the API it describes | `/partner/v1/safe/lookup` |
| `cross-origin-invalid` | `/reports/embedded` (linked) | COOP `same-site` and CORP `same-host`, values browsers don't recognize | `/safe/reports/embedded` |
| `cookie-duplicate`, `cookie-password` | `/preferences`, `/remember` (linked) | A cookie set twice in one response; a remember-me cookie holding a user name and (fake) password, Base64 encoded | `/safe/preferences`, `/safe/remember` |
| `react2shell` | `POST /rsc/` (linked page, `Next-Action` header) | A page that looks like a Next.js App Router page and resolves Server Action Flight references through inherited properties, as React Server Components did before CVE-2025-55182 was fixed. Simulated over a fixed model of `{}`, `Object`, and `Function`: nothing is evaluated | `/safe/rsc/` |
| `spring4shell` | `GET /spring/greeting?name=` (linked) | Request parameters bind, as in Spring MVC before 5.3.18 on JDK 9+, through `class.module.classLoader` to Tomcat's access log valve: a boolean property given a non-boolean is a 400, unknown properties are ignored. Simulated over a fixed model; nothing is stored | `/safe/spring/greeting` |
| `csti-angular` | `GET /cards?name=` (linked) | Client-side template injection: the name is reflected HTML-escaped inside an `ng-app` element. The page loads a stand-in for AngularJS (`/static/js/angular.min.js`) that interpolates only `{{integer*integer}}`, so nothing an attacker sends can run | `/safe/cards` (`ng-non-bindable`) |
| `dom-cookie`, `dom-storage`, `dom-websocket`, `dom-document-domain` | `/dom/lang?lang=`, `/dom/theme#`, `/dom/live?server=`, `/dom/region#` (linked) | Page scripts put URL data into document.cookie, localStorage, a WebSocket's host (a `.invalid` host by default), and document.domain | `/safe/dom/lang` (allowlisted, encoded) |
| `dom-message` | `/dom/widget` (linked) | A message handler writes `event.data` to innerHTML without checking the sender | `/safe/dom/widget` (checks `event.origin`, writes text) |
| `prototype-pollution` | `/dom/filters?` (linked) | A query-string parser writes nested keys into an object, so `__proto__[x]` and `constructor[prototype][x]` reach `Object.prototype` | `/safe/dom/filters` (refuses those keys) |
| `csrf-token-ignored`, `csrf-token-optional` | `POST /prefs/email`, `POST /prefs/alerts` (linked forms) | Forms with a `csrf_token` the server never checks, or checks only when sent | `/safe/prefs/email` (bound to a cookie, checked) |
| `csrf-header-ignored`, `csrf-header-presence` | `POST /notices/api/seen`, `/notices/api/pin` (sent by the linked app at `/notices/`) | JSON APIs called with an `X-CSRF-Token` header: one ignores it (and accepts the request cross-site, as `text/plain`), one requires it but not its value | `/safe/notices/` (checked against a cookie) |
| `soap-action-spoofing` | `POST /soap/catalog.asmx` | GetProduct and ListOrders dispatched by the body, whatever `SOAPAction` names | `/safe/soap/catalog.asmx` (a mismatch is a fault) |
| `soap-sqli` | `POST /soap/inventory.asmx` (linked help page; WSDL at `?wsdl`, naming an internal host) | SQL injection in a SOAP operation (GetItem's id): a quote produces a SOAP fault with MySQL's syntax error | `/safe/soap/inventory.asmx` |
| `referer-leak` | `/reset/done?token=` (linked) | A page whose URL carries a token, with `Referrer-Policy: unsafe-url`, loading an image from and linking to other sites | `/safe/reset/done` |
| `cookie-prefix`, `cookie-domain` | `/prefs` (linked; HTTPS only) | A `__Host-` cookie with a Path; a remember-me cookie with a Domain | |
| `cache-poisoning-news` | `/news` (linked) | A cache keyed on the URL alone in front of a page that builds a script URL from `X-Forwarded-Host` | `/safe/news` (header in the key) |
| `csrf-forms` | POST forms (`/ping` and others) | No anti-CSRF tokens, with a session cookie (`ASP.NET_SessionId`) lacking SameSite | |
| `credentials-exposed` | `/.git-credentials`, `/.vscode/sftp.json`, `/.htpasswd` | Credential files with fake values (not linked) | |
| `werkzeug-console`, `spring-actuator`, `symfony-profiler`, `laravel-ignition` | `/console`, `/actuator`, `/_profiler/`, `/_ignition/health-check` | Debug tooling left on: static pages, nothing executes (the console is PIN-locked; no heap dump is served) | |
| `hg-exposed`, `nginx-status`, `crossdomain-permissive`, `ws-ftp-log`, `version-file`, `elmah-exposed`, `trace-axd-exposed` | `/.hg/requires`, `/nginx_status`, `/crossdomain.xml`, `/WS_FTP.LOG`, `/readme.html`, `/elmah.axd`, `/trace.axd` | Exposed files (not linked) | |

### Software version scenarios

| ID | Path | Detected version |
|----|------|------------------|
| `software-wordpress` | `GET /blog`, `/readme.html` | WordPress 4.9.8 (generator tag, readme) |
| `software-unsupported-banner` | `GET /wiki` | `Server: Apache/2.2.34 (Unix) PHP/5.6.40` |
| `software-tomcat-error-page` | `GET /reports/*` | Apache Tomcat 8.5.32 default 404 page |
| `software-apache-modules` | `GET /tools` | `Apache/2.4.41 (Unix) OpenSSL/1.1.1d mod_perl/2.0.11 Perl/v5.30.0 mod_wsgi/4.6.8 Python/3.8` (OpenSSL, Perl, and Python end-of-life) |
| `software-phpinfo-php` | `GET /phpinfo.php` | `X-Powered-By: PHP/5.0.4` |
| `software-nginx-error-page` | unknown paths | `nginx/1.14.0 (Ubuntu)` default 404 page (distribution banner) |

The legacy ASP.NET page reports ASP.NET 4.0.30319 and MVC 5.2, which are current, as negative cases.

All XSS scenarios send a Content-Security-Policy that blocks scripts.

Known accounts: `admin` / `admin123`, `admin@example.com` / `admin`, and `test@example.com` / `test`. User directory entries (`/user`): `alice`, `bob`.

The full list is in [scenarios.go](scenarios.go), and is also served as JSON at
`/.well-known/xenon/scenarios.json` (not linked from any page). It includes
each scenario's parameter, CWE, twin, and whether it is reachable by crawling
from `/`.

Simulated delays (`SLEEP(n)`, `sleep n`) are capped at 10 seconds by default
(`-max-sleep`).

## Running

```sh
# Docker: HTTP on 5000, HTTPS (self-signed) on 5443
docker build -t xenon .
docker run --rm -p 5000:5000 -p 5443:5443 xenon

# From source
go run ./cmd/xenon -addr :5000 -tls-addr :5443
```

### In Go tests

Xenon is a plain `http.Handler`, so Go projects can run it in-process with no
network setup:

```go
import "github.com/adcaudill/xenon"

srv := httptest.NewServer(xenon.New(xenon.Options{}))
defer srv.Close()
// scan srv.URL ...  (or httptest.NewTLSServer for HTTPS)
```

`xenon.Scenarios()` returns the scenario list for asserting coverage.

The blind scenarios make no lookups of their own: set `Options.Lookup` to
learn the host a payload names where the evaluator xenon simulates would
look it up (an out-of-band check's DNS query), and record it as an
interaction:

```go
xenon.New(xenon.Options{Lookup: func(host string) { oob.Record(host) }})
```

## Development

```sh
go test -race ./...
golangci-lint run
```

When adding a scenario: implement it (with a safe twin where it makes sense),
add it to `scenarios.go`, link it from the home page if it should be
discoverable by crawling, and add tests. `TestManifest` checks that twins pair
up and that the `linked` flags match what a crawler can reach.

## License

MIT. See [LICENSE](LICENSE).
