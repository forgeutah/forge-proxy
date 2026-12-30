package linkkeys

import (
	"html/template"
	"net/http"
)

// The check's own pages are few and plain: a member passes through them a
// handful of times. Every value goes through html/template.

var pageTmpl = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} · Forge Auth</title>
<style>
body { font-family: system-ui, sans-serif; max-width: 34rem; margin: 4rem auto; padding: 0 1rem; color: #1a1a1a; line-height: 1.5; }
code { background: #f3f3f3; padding: 0.1em 0.3em; border-radius: 3px; word-break: break-all; }
input[type=text] { font: inherit; padding: 0.5rem; width: 100%; box-sizing: border-box; margin: 0.25rem 0 1rem; }
button, a.button { font: inherit; padding: 0.5rem 1rem; cursor: pointer; }
.actions { display: flex; gap: 1rem; align-items: center; margin-top: 1.5rem; }
</style>
</head>
<body>
<h1>{{.Title}}</h1>
{{if .Ask}}
<p>This app is open to people another Forge member has vouched for. Sign in
to your LinkKeys account to show that you are one of them.</p>
<form method="get" action="/auth/linkkeys/start">
<input type="hidden" name="return_to" value="{{.ReturnTo}}">
<label for="account">Your LinkKeys account</label>
<input type="text" id="account" name="account" placeholder="name@example.com" required
       autocapitalize="none" autocorrect="off" spellcheck="false" autofocus>
<button type="submit">Continue</button>
</form>
{{else if .Confirm}}
<p>You signed in to the LinkKeys account {{if .DisplayName}}<strong>{{.DisplayName}}</strong>,{{end}}
<code>{{.Account}}</code>.</p>
<p>Link it to your Forge account <strong>{{.Member}}</strong>? From then on it is
the only LinkKeys account that counts for you here. Only a Forge admin can undo the link.</p>
<form method="post" action="/auth/linkkeys/confirm">
<div class="actions">
<button type="submit">Link this account</button>
<a href="/">Cancel</a>
</div>
</form>
{{else}}
<p>{{.Message}}</p>
{{if .RetryURL}}<p><a href="{{.RetryURL}}">Try again</a></p>{{end}}
{{end}}
</body>
</html>
`))

type page struct {
	Title string

	// Ask: the form for a member's LinkKeys account.
	Ask      bool
	ReturnTo string

	// Confirm: the question before a link is made.
	Confirm     bool
	DisplayName string
	Account     string
	Member      string

	// Otherwise: a message, and where to try again.
	Message  string
	RetryURL string
}

func writePage(w http.ResponseWriter, status int, p page) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(status)
	_ = pageTmpl.Execute(w, p)
}
