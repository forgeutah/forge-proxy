package sshenroll

import (
	"html"
	"net/http"
	"strings"

	"github.com/forgeutah/forge-proxy/internal/buildinfo"
)

// The enrollment pages share the sign-in page's design: the same two
// stylesheets (served by internal/web at the auth host root), the same card,
// top bar and footer. They are rendered here as plain HTML rather than by
// the React app because they must work without script: a member reaches
// them from a link printed in a terminal, and the page states a fingerprint
// they are asked to trust.
//
// Nothing in the markup uses a style attribute or a script, so the pages
// ship a much tighter Content-Security-Policy than the sign-in page can.
// Layout the React components do with inline styles lives in the
// "server-rendered pages" section of auth.css instead.

// pageCSP allows the two same-origin stylesheets, the Google Fonts they
// import, and nothing else.
const pageCSP = "default-src 'none'; " +
	"style-src 'self' https://fonts.googleapis.com; " +
	"font-src 'self' https://fonts.gstatic.com; " +
	"img-src 'self' data:; " +
	"frame-ancestors 'none'; " +
	"base-uri 'none'; " +
	"form-action 'none'"

// page is the content of one enrollment page; the shell around it is shared.
type page struct {
	title     string // <title> prefix
	pillClass string // ok | warn | err | idle
	pillText  string
	heading   string
	cursor    bool   // blinking caret after the heading, as on the sign-in card
	lede      string // trusted HTML
	body      string // trusted HTML, placed in the card below the lede
	eyebrow   string // small label over the heading; "ssh key" when empty
	sub       string // word beside the build under the logo; "ssh" when empty
	head      string // trusted HTML, added to <head>
}

// Card is the content of one page in the shared card, for the other
// packages that render server-side pages on the auth host. Lede, Body and
// Head are trusted HTML: escape anything a request supplied.
type Card struct {
	Title     string // <title> prefix
	PillClass string // ok | warn | err | idle
	PillText  string
	Eyebrow   string // small label over the heading
	Sub       string // word beside the build under the logo
	Heading   string
	Lede      string
	Body      string
	Head      string
}

// WriteCard sends c in the shared card with the headers every such page
// carries. csp replaces the default policy when it is not empty: a page
// with a form needs a form-action the enrollment pages do not.
func WriteCard(w http.ResponseWriter, status int, c Card, csp string) {
	writePageCSP(w, status, page{
		title: c.Title, pillClass: c.PillClass, pillText: c.PillText,
		heading: c.Heading, lede: c.Lede, body: c.Body,
		eyebrow: c.Eyebrow, sub: c.Sub, head: c.Head,
	}, csp)
}

// BaseCSP is the policy of a page that only shows something. A caller of
// WriteCard that needs more starts from it.
const BaseCSP = pageCSP

// writePage sends p with the headers every enrollment page carries.
//
// Referrer-Policy is same-origin because the URL holds the one-time token:
// it is told to this host and to nobody else. It is not no-referrer, which
// would be tighter, because under no-referrer a browser sends "Origin: null"
// with a form's POST, even to the page's own host, and the Origin check on
// that POST is what makes a button the member's own. A page with a button
// on it then answers every press with "forbidden".
func writePage(w http.ResponseWriter, status int, p page) {
	writePageCSP(w, status, p, "")
}

func writePageCSP(w http.ResponseWriter, status int, p page, csp string) {
	if csp == "" {
		csp = pageCSP
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(p.render()))
}

func (p page) render() string {
	build := html.EscapeString(buildLabel(buildinfo.Get()))
	eyebrow, sub := p.eyebrow, p.sub
	if eyebrow == "" {
		eyebrow = "ssh key"
	}
	if sub == "" {
		sub = "ssh"
	}
	cursor := ""
	if p.cursor {
		cursor = `<span class="cursor"></span>`
	}
	var b strings.Builder
	b.WriteString(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>` + html.EscapeString(p.title) + ` · Forge Auth</title>
<link rel="icon" type="image/svg+xml" href="/images/forge-icon.svg">
<link rel="stylesheet" href="/styles/tokens.css">
<link rel="stylesheet" href="/styles/auth.css">
` + p.head + `</head>
<body>
<div class="auth-stage">
<div class="auth-dotgrid"></div>
<div class="auth-glow"></div>
<div class="auth-topbar">
<span></span>
<div class="meta">
<span class="stat"><span class="dot"></span> all systems normal</span>
<span class="sep">·</span>
<span>auth-proxy ` + build + `</span>
</div>
</div>
<div class="auth-main">
<div class="va-card with-ascii">
<div class="card-head">
<div class="logo-row">
` + forgeMarkSVG + `
<div>
<div class="text">forge<span class="accent">/</span>auth</div>
<span class="sub">` + html.EscapeString(sub) + ` · ` + build + `</span>
</div>
</div>
<span class="pill ` + p.pillClass + `"><span class="pill-dot"></span> ` + html.EscapeString(p.pillText) + `</span>
</div>
<div>
<span class="eyebrow">` + html.EscapeString(eyebrow) + `</span>
<h1 class="card-title">` + html.EscapeString(p.heading) + cursor + `</h1>
<p class="lede">` + p.lede + `</p>
</div>
<div class="card-stack fade-in">
` + p.body + `
</div>
</div>
</div>
<div class="auth-foot">
<span class="sep">©</span>
<span>Forge Utah Foundation</span>
</div>
</div>
</body>
</html>
`)
	return b.String()
}

// buildLabel mirrors formatBuild in auth-variants.jsx so the version shown
// here reads the same as on the sign-in card.
func buildLabel(b buildinfo.Info) string {
	dirty := ""
	if b.Dirty {
		dirty = "*"
	}
	switch {
	case b.Version == "":
		return "—"
	case b.Version != "dev":
		return "v" + b.Version + dirty
	case b.Commit != "":
		return "dev (" + b.Commit + dirty + ")"
	default:
		return "dev"
	}
}

// fingerprintBlock renders the key fingerprint the way the sign-in card
// renders its destination row.
func fingerprintBlock(fingerprint string) string {
	return `<div class="fp-block">
<span class="lbl">fingerprint</span>
<span class="fp">` + html.EscapeString(fingerprint) + `</span>
</div>`
}

// panelRow is one line of a state panel. msg is trusted HTML.
type panelRow struct {
	kind  string // ok | warn | err | info
	glyph string
	msg   string
}

// statePanel renders the sign-in card's log-style status panel. variant is
// "", ok-block, warn-block or err-block.
func statePanel(variant, title, status string, rows ...panelRow) string {
	var b strings.Builder
	b.WriteString(`<div class="state-panel ` + variant + `">
<div class="head"><span class="label">` + html.EscapeString(title) + `</span><span>` + html.EscapeString(status) + `</span></div>
<div class="log">
`)
	for _, r := range rows {
		b.WriteString(`<div class="row ` + r.kind + `"><span class="glyph">` + r.glyph + `</span><span class="msg">` + r.msg + `</span></div>
`)
	}
	b.WriteString(`</div>
</div>`)
	return b.String()
}

// confirmCSP is the page policy with the one form the confirmation needs.
const confirmCSP = "default-src 'none'; " +
	"style-src 'self' https://fonts.googleapis.com; " +
	"font-src 'self' https://fonts.gstatic.com; " +
	"img-src 'self' data:; " +
	"frame-ancestors 'none'; " +
	"base-uri 'none'; " +
	"form-action 'self'"

func keyWarnings() string {
	return statePanel("", "Before you continue", "check",
		panelRow{"info", "ℹ", "Check the fingerprint matches <code>ssh-keygen -lf ~/.ssh/id_ed25519.pub</code> on your laptop."},
		panelRow{"warn", "!", "Only continue if you started this from your own terminal: whoever holds this key will be able to sign in as you."},
	)
}

// startPage is the enrollment page for a visitor who is not signed in: the
// fingerprint, and the way to the sign-in page.
func startPage(fingerprint, signInURL string) page {
	return page{
		title:     "Register SSH key",
		pillClass: "idle",
		pillText:  "one-time link",
		heading:   "Register your SSH key",
		cursor:    true,
		lede:      "You're about to link this SSH key to your Forge account. Sign in first.",
		body: fingerprintBlock(fingerprint) + "\n" + keyWarnings() + "\n" +
			`<a class="btn-primary" href="` + html.EscapeString(signInURL) + `">Sign in to register this key</a>
<p class="card-note">You will come back to this page to confirm.</p>`,
	}
}

// confirmPage is the enrollment page for a signed-in member: the
// fingerprint, who they are signed in as, and the button that registers the
// key to them.
func confirmPage(fingerprint, member, action string) page {
	return page{
		title:     "Register SSH key",
		pillClass: "idle",
		pillText:  "one-time link",
		heading:   "Register your SSH key",
		cursor:    true,
		lede:      "You're about to link this SSH key to <strong>" + html.EscapeString(member) + "</strong>.",
		body: fingerprintBlock(fingerprint) + "\n" + keyWarnings() + "\n" +
			`<form method="post" action="` + html.EscapeString(action) + `">
<button class="btn-primary" type="submit">Register this key</button>
</form>
<p class="card-note">A terminal waiting on this link carries on by itself.</p>`,
	}
}

// successPage confirms the key is bound.
func successPage(fingerprint string) page {
	return page{
		title:     "Key registered",
		pillClass: "ok",
		pillText:  "registered",
		heading:   "Key registered",
		lede:      "This fingerprint is now bound to your account.",
		body: fingerprintBlock(fingerprint) + "\n" +
			statePanel("ok-block", "Registered", "200 OK",
				panelRow{"ok", "✓", "Go back to your terminal. If it is waiting on this link it will carry on by itself; otherwise retry your SSH command."},
				panelRow{"ok", "✓", "Later connections authenticate automatically."},
			),
	}
}

// invalidLinkPage is the unknown, expired or already-used token landing. The
// copy is deliberately the same for all three.
func invalidLinkPage() page {
	return page{
		title:     "Invalid enrollment link",
		pillClass: "err",
		pillText:  "invalid",
		heading:   "Invalid enrollment link",
		lede:      "This enrollment URL is no longer valid. It may have expired, already been used, or never existed.",
		body: statePanel("err-block", "Link rejected", "404",
			panelRow{"info", "ℹ", "Re-run your <code>ssh</code> command to get a fresh URL."},
		),
	}
}

// keyTakenPage is the "this fingerprint already belongs to a different user"
// landing. It deliberately does not reveal who owns it.
func keyTakenPage() page {
	return page{
		title:     "Key already registered",
		pillClass: "warn",
		pillText:  "conflict",
		heading:   "Key already registered",
		lede:      "This SSH public key is registered to another Forge Utah user.",
		body: statePanel("warn-block", "Not registered", "409",
			panelRow{"warn", "!", "If you didn't expect this, contact an administrator."},
		),
	}
}
