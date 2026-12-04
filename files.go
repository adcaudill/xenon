package xenon

import "net/http"

// Exposed files. Contents are clearly fake: no real credentials.

const gitConfig = `[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = https://git.example.com/xenon/xenon-web.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
`

const dotEnv = `# xenon simulated environment file - all values are fake
APP_ENV=production
APP_DEBUG=false
APP_KEY=base64:ZmFrZS1rZXktZm9yLXhlbm9uLXRlc3Rpbmctb25seQ==
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_DATABASE=xenon
DB_USERNAME=xenon
DB_PASSWORD=not-a-real-password
MAIL_HOST=smtp.example.com
`

func plainText(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}
}

const hgRequires = "dotencode\nfncache\ngeneraldelta\nrevlogv1\nsparserevlog\nstore\n"

const nginxStatus = "Active connections: 3 \nserver accepts handled requests\n 1042 1042 4387 \nReading: 0 Writing: 1 Waiting: 2 \n"

const crossdomain = `<?xml version="1.0"?>
<!DOCTYPE cross-domain-policy SYSTEM "http://www.adobe.com/xml/dtds/cross-domain-policy.dtd">
<cross-domain-policy>
  <allow-access-from domain="*" />
</cross-domain-policy>
`

const wsFTPLog = `2003.02.03 13:26 B C:\inetpub\wwwroot\xenon\index.html --> ftp.xenon.example.com /public_html index.html
2003.02.03 13:26 B C:\inetpub\wwwroot\xenon\config.inc.php --> ftp.xenon.example.com /public_html config.inc.php
`

const wpReadme = `<!DOCTYPE html>
<html>
<head><meta name="viewport" content="width=device-width" /><meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<title>WordPress &#8250; ReadMe</title></head>
<body>
<h1 id="logo"><a href="https://wordpress.org/">WordPress</a><br /> Version 4.9.8</h1>
<p style="text-align: center">Semantic Personal Publishing Platform</p>
</body>
</html>
`

const elmah = `<!DOCTYPE html><html><head><title>Error log for /LM/W3SVC/1/ROOT on XENON-WEB01 (Page #1)</title></head>
<body><h1 id="PageTitle">Error Log for <span id="ApplicationName" title="/LM/W3SVC/1/ROOT"><strong>/LM/W3SVC/1/ROOT</strong> on <strong>XENON-WEB01</strong></span></h1>
<table><tr><td>System.NullReferenceException</td><td>Object reference not set to an instance of an object.</td></tr></table>
</body></html>
`

const traceAxd = `<html><head><title>Application Trace</title></head><body>
<h1>Application Trace</h1><h2>/xenon-legacy</h2>
<table><tr><th>No.</th><th>Time of Request</th><th>File</th><th>Status Code</th><th>Verb</th></tr>
<tr><td>1</td><td>12/10/2024 2:32:11 PM</td><td>default.aspx</td><td>200</td><td>GET</td></tr></table>
</body></html>
`

func htmlText(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}
}
