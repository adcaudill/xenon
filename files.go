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
