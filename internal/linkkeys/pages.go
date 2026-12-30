package linkkeys

import (
	"crypto/rand"
	"encoding/base64"
	"html/template"
	"net/http"
	"net/url"
	"strings"
)

// The pages of the trip through LinkKeys. They wear the sign-in page's
// colours so that a member passing through sees one site, not three, and
// they carry everything inline: no font, script or image is fetched, so
// each paints at once. Every value goes through html/template.

const pageHead = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>{{.Title}} · Forge Auth</title>
<!--head-->
<style>
:root { --bg: #0B0E13; --card: #11151C; --border: #232936; --border-strong: #2E3645;
  --fg: #C8CFDB; --fg-max: #FFFFFF; --fg-dim: #6B7689; --accent: #C04058; --accent-bright: #E0445F;
  --cyan: #67E8F9; --mono: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace; }
* { box-sizing: border-box; }
html, body { height: 100%; }
body { margin: 0; background: var(--bg); color: var(--fg); display: flex; align-items: center; justify-content: center;
  font-family: system-ui, -apple-system, "Segoe UI", sans-serif; line-height: 1.55; padding: 1rem; }
.card { width: 100%; max-width: 31rem; background: var(--card); border: 1px solid var(--border); border-radius: 3px; padding: 2rem; }
.mark { font-family: var(--mono); font-weight: 700; color: var(--fg-max); font-size: 1.05rem; }
.mark b { color: var(--accent); font-weight: 700; }
.eyebrow { font-family: var(--mono); font-size: .7rem; letter-spacing: .14em; text-transform: uppercase; color: var(--accent); margin: 1.5rem 0 .4rem; }
h1 { font-family: var(--mono); font-size: 1.35rem; color: var(--fg-max); margin: 0 0 .75rem; }
p { margin: 0 0 .9rem; }
code { font-family: var(--mono); font-size: .85em; color: var(--cyan); word-break: break-all; }
strong { color: var(--fg-max); }
a { color: var(--accent-bright); }
label { display: block; font-family: var(--mono); font-size: .75rem; color: var(--fg-dim); margin-bottom: .35rem; }
input[type=text] { width: 100%; font: inherit; font-family: var(--mono); font-size: .9rem; color: var(--fg-max);
  background: #07090C; border: 1px solid var(--border); border-radius: 2px; padding: .65rem .75rem; margin-bottom: 1rem; }
input[type=text]:focus { outline: none; border-color: var(--border-strong); }
button { font-family: var(--mono); font-weight: 600; font-size: .85rem; color: #fff; background: var(--accent);
  border: 1px solid var(--accent); border-radius: 2px; padding: .65rem 1.1rem; cursor: pointer; }
button:hover { background: var(--accent-bright); }
.actions { display: flex; gap: 1.25rem; align-items: center; margin-top: 1.25rem; }
.actions a { font-family: var(--mono); font-size: .85rem; color: var(--fg-dim); }
.wait { display: flex; align-items: center; gap: .75rem; font-family: var(--mono); font-size: .9rem; color: var(--fg-max); }
.spin { width: 1rem; height: 1rem; border: 2px solid var(--border-strong); border-top-color: var(--accent-bright);
  border-radius: 50%; animation: spin .8s linear infinite; flex: none; }
@keyframes spin { to { transform: rotate(360deg); } }
/* What a member needs only if the page does not move on by itself: it
   stays out of sight for the moment the page is normally on screen. */
.late { opacity: 0; animation: late .3s ease 2.5s forwards; margin-top: 1.25rem; }
@keyframes late { to { opacity: 1; } }
@media (prefers-reduced-motion: reduce) { .spin { animation: none; } }
</style>
</head>
<body>
<main class="card">
<div class="mark">forge<b>/</b>auth</div>
`

const pageFoot = `</main>
</body>
</html>
`

var pageTmpl = template.Must(template.New("page").Parse(pageHead + `<div class="eyebrow">{{if .Confirm}}one time only{{else if .Ask}}one more step{{else}}linkkeys{{end}}</div>
<h1>{{.Title}}</h1>
{{if .Ask}}
<p>This app is open to people another Forge member has vouched for. Sign in
to your LinkKeys account to show that you are one of them.</p>
<form method="get" action="/auth/linkkeys/start">
<input type="hidden" name="return_to" value="{{.ReturnTo}}">
<label for="account">Your LinkKeys account</label>
<input type="text" id="account" name="account" placeholder="name@{{.Domain}}" required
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
{{if .RetryURL}}<div class="actions"><a href="{{.RetryURL}}">Try again</a></div>{{end}}
{{end}}
` + pageFoot))

type page struct {
	Title string

	// Ask: the form for a member's LinkKeys account.
	Ask      bool
	ReturnTo string
	// Domain is the RP's own LinkKeys domain, shown as the example of
	// what to type: most members' accounts are there.
	Domain string

	// Confirm: the question before a link is made.
	Confirm     bool
	DisplayName string
	Account     string
	Member      string

	// Otherwise: a message, and where to try again.
	Message  string
	RetryURL string
}

// pageHeaders sets what every page here carries.
//
// Referrer-Policy is same-origin, not no-referrer: under no-referrer a
// browser sends "Origin: null" with a form's POST, even to the page's own
// host, and the confirmation's Origin check would refuse every member who
// pressed its button. Nothing is told to another site either way.
func pageHeaders(w http.ResponseWriter, csp string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; "+csp)
}

func writePage(w http.ResponseWriter, status int, p page) {
	pageHeaders(w, "form-action 'self'")
	w.WriteHeader(status)
	_ = pageTmpl.Execute(w, p)
}

// The two pages a member only passes through. Each moves on by itself the
// moment it loads; the button or link is for a browser that will not, and
// stays hidden for the two seconds nobody needs it.

// outTmpl posts the signed request to the member's home domain. It has to
// be a page with a form: the request is too large for a URL.
var outTmpl = template.Must(template.New("out").Parse(pageHead + `<div class="eyebrow">linkkeys</div>
<div class="wait"><span class="spin"></span><span>Taking you to {{.Host}}…</span></div>
<form id="go" method="post" action="{{.Action}}">
{{range $name, $values := .Fields}}{{range $values}}<input type="hidden" name="{{$name}}" value="{{.}}">
{{end}}{{end}}<div class="late"><button type="submit">Continue to LinkKeys</button></div>
</form>
<script nonce="{{.Nonce}}">document.getElementById("go").submit();</script>
` + pageFoot))

// backTmpl is what the browser shows while the proxy checks what the home
// domain sent back, which takes a second or two of calls to the RP server.
// Without it that wait is spent on the home domain's blank hand-off page.
var backTmpl = template.Must(template.New("back").Parse(strings.Replace(pageHead, "<!--head-->",
	// For a browser that runs no script. It belongs in the head.
	`<meta http-equiv="refresh" content="0;url={{.Next}}">`, 1) + `<div class="eyebrow">linkkeys</div>
<div class="wait"><span class="spin"></span><span>Signing you in…</span></div>
<div class="late"><div class="actions"><a href="{{.Next}}">Continue</a></div></div>
<script nonce="{{.Nonce}}">location.replace({{.Next}});</script>
` + pageFoot))

// scriptNonce is a fresh value for one page's one inline script.
func scriptNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // on failure the script is refused and the button remains
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// writeOutbound sends the page that posts fields to action, on the home
// domain. The page may post there and nowhere else.
func writeOutbound(w http.ResponseWriter, action string, fields url.Values) {
	nonce := scriptNonce()
	origin, host := "'none'", "LinkKeys"
	if u, err := url.Parse(action); err == nil && u.Host != "" {
		origin, host = u.Scheme+"://"+u.Host, u.Hostname()
	}
	pageHeaders(w, "script-src 'nonce-"+nonce+"'; form-action "+origin)
	_ = outTmpl.Execute(w, struct {
		Title, Host, Action, Nonce string
		Fields                     url.Values
	}{"Taking you to LinkKeys", host, action, nonce, fields})
}

// writeInbound sends the page that waits on next, a path on this host.
func writeInbound(w http.ResponseWriter, next string) {
	nonce := scriptNonce()
	pageHeaders(w, "script-src 'nonce-"+nonce+"'; form-action 'none'")
	_ = backTmpl.Execute(w, struct{ Title, Next, Nonce string }{"Signing you in", next, nonce})
}
