package xenon

import (
	"fmt"
	"net/http"
)

// render writes a full HTML page. body is inserted verbatim: callers must
// escape anything user-controlled unless the scenario is deliberately
// vulnerable.
func render(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintf(w, layout, title, body) //nolint:gosec,nolintlint // body is unescaped by design (callers escape unless simulating XSS); gosec reports it only on some builds
}

const backLink = `<div style="margin-bottom:10px;"><a href="/" class="back-link">&larr; Back to Home</a></div>`

func alertError(label, msg string) string {
	return fmt.Sprintf(`<div class='alert-error'><strong>%s</strong> %s</div>`, label, msg)
}

func alertInfo(label, msg string) string {
	return fmt.Sprintf(`<div class='alert-info'><strong>%s</strong> %s</div>`, label, msg)
}

const layout = `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>%s</title>
    <style>
      body { font-family: Arial, sans-serif; background: #f7f7fa; color: #222; margin: 0; padding: 0; }
      .container { max-width: 600px; margin: 60px auto; background: #fff; border-radius: 8px;
        box-shadow: 0 2px 8px rgba(0,0,0,0.07); padding: 32px; }
      h1 { color: #3a3a7c; margin-bottom: 16px; }
      h2 { font-size: 1.1em; margin: 24px 0 10px; }
      ul.links { list-style: none; padding: 0; }
      ul.links a { text-decoration: none; font-weight: bold; }
      .back-link { color: #3a3a7c; text-decoration: none; font-size: 1em; }
      .desc { margin-bottom: 18px; color: #444; font-size: 1.08em; }
      form { margin-top: 24px; display: flex; align-items: center; gap: 12px; }
      form.stacked { flex-direction: column; align-items: stretch; max-width: 350px; }
      input[type=text], input[type=password] { flex: 1; padding: 10px; border-radius: 4px;
        border: 1px solid #ccc; font-size: 1em; }
      button { padding: 10px 20px; border-radius: 4px; border: none; background: #3a3a7c;
        color: #fff; font-size: 1em; cursor: pointer; }
      button:hover { background: #2a2a5c; }
      pre { padding: 12px; margin: 8px 0; border-radius: 4px; font-family: monospace; white-space: pre-wrap; }
      .alert-error { background: #ffeaea; border-left: 4px solid #c00; color: #222; padding: 12px;
        margin-top: 24px; border-radius: 4px; }
      .alert-info { background: #f0f8ff; border-left: 4px solid #3a3a7c; color: #222; padding: 12px;
        margin-top: 24px; border-radius: 4px; }
      @media (prefers-color-scheme: dark) {
        body { background: #181a20; color: #f5f7fa; }
        .container { background: #232635; box-shadow: 0 2px 8px rgba(0,0,0,0.25); }
        h1 { color: #e0e6ff; }
        input[type=text], input[type=password] { background: #232635; color: #f5f7fa; border: 1px solid #888; }
        button { background: #23265c; color: #fff; }
        button:hover { background: #3a3a7c; }
        a, .back-link { color: #6ec6ff; }
        .desc { color: #b8c7e0; }
        .alert-error { background: #2a1a1a; border-left: 4px solid #ff5c5c; color: #fff0f0; }
        .alert-info { background: #1a2230; border-left: 4px solid #e0e6ff; color: #e0e6ff; }
      }
    </style>
  </head>
  <body>
    <div class="container">
      %s
    </div>
    <footer style="text-align:center; margin-top:40px; color:#888; font-size:0.95em;">
      Copyright &copy; <a href="https://adamcaudill.com">Adam Caudill</a>
    </footer>
  </body>
</html>
`
