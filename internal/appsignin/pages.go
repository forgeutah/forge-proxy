package appsignin

import (
	"html"
	"net/http"
	"strings"

	"github.com/forgeutah/forge-proxy/internal/sshenroll"
	"github.com/forgeutah/forge-proxy/internal/user"
)

// The pages use the card the enrollment pages use, for the same reason:
// they must work without script.

// formCSP is the page policy with one thing more: the confirm page's form
// may post to this host.
var formCSP = strings.Replace(sshenroll.BaseCSP, "form-action 'none'", "form-action 'self'", 1)

func writeCard(w http.ResponseWriter, status int, c sshenroll.Card, csp string) {
	c.Eyebrow, c.Sub = "app sign-in", "apps"
	sshenroll.WriteCard(w, status, c, csp)
}

func hidden(name, value string) string {
	return `<input type="hidden" name="` + name + `" value="` + html.EscapeString(value) + `">`
}

// confirmPage asks the member whether the app may sign in as them.
func confirmPage(q request, u *user.User) sshenroll.Card {
	who := html.EscapeString(u.Name)
	if u.Email != "" {
		who += ` (` + html.EscapeString(u.Email) + `)`
	}
	app := html.EscapeString(q.app)
	return sshenroll.Card{
		Title:     "Sign in to " + q.app,
		PillClass: "idle",
		PillText:  "waiting for you",
		Heading:   "Sign in to " + q.app + "?",
		Lede:      app + " on this device is asking to sign in as <strong>" + who + "</strong>.",
		Body: `<div class="state-panel warn-block">
<div class="head"><span class="label">Before you continue</span><span>check</span></div>
<div class="log">
<div class="row warn"><span class="glyph">!</span><span class="msg">Only continue if you just chose to sign in from ` + app + ` yourself. If this page opened by itself, close it.</span></div>
</div>
</div>
<form method="post" action="/auth/app/start">
` + hidden("redirect_uri", q.redirectURI) + hidden("code_challenge", q.challenge) + hidden("state", q.state) + `
<button class="slack-btn" type="submit"><span>Continue to ` + app + `</span></button>
</form>
<p class="card-note">The app gets a session of its own. Signing out there does not sign this browser out.</p>`,
	}
}

// openAppPage sends the browser to the app, and says what to do if the
// browser asks first or does nothing. to is the app's redirect_uri with the
// code on it.
func openAppPage(app, to string) sshenroll.Card {
	name := html.EscapeString(app)
	link := html.EscapeString(to)
	return sshenroll.Card{
		Title:     "Back to " + app,
		PillClass: "ok",
		PillText:  "signed in",
		Heading:   "Back to " + app,
		Lede:      "You are signed in. Your browser may ask whether it can open " + name + ": allow it.",
		// A refresh, not a redirect: the browser stays on a page that
		// explains itself while the operating system finds the app.
		Head: `<meta http-equiv="refresh" content="0;url=` + link + `">
`,
		Body: `<a class="slack-btn" href="` + link + `"><span>Open ` + name + `</span></a>
<p class="card-note">Nothing happened? Press the button. You can close this page once ` + name + ` has opened.</p>`,
	}
}

// badRequestPage is for a start request that does not check out. It is the
// same whatever was wrong with it.
func badRequestPage() sshenroll.Card {
	return sshenroll.Card{
		Title:     "Sign-in link not valid",
		PillClass: "err",
		PillText:  "invalid",
		Heading:   "This sign-in link is not valid",
		Lede:      "It did not come from an app this site knows, or part of it is missing.",
		Body: `<div class="state-panel err-block">
<div class="head"><span class="label">Link rejected</span><span>400</span></div>
<div class="log">
<div class="row info"><span class="glyph">ℹ</span><span class="msg">Go back to the app and choose sign in again. If it keeps happening, the app may need updating.</span></div>
</div>
</div>`,
	}
}

// signedOutPage is for a member who pressed the button after their session
// ended.
func signedOutPage() sshenroll.Card {
	return sshenroll.Card{
		Title:     "Signed out",
		PillClass: "warn",
		PillText:  "signed out",
		Heading:   "You are no longer signed in",
		Lede:      "Your session here ended before you pressed the button.",
		Body: `<div class="state-panel warn-block">
<div class="head"><span class="label">Not signed in</span><span>401</span></div>
<div class="log">
<div class="row info"><span class="glyph">ℹ</span><span class="msg">Go back to the app and choose sign in again.</span></div>
</div>
</div>`,
	}
}
