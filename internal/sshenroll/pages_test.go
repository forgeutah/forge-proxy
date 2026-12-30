package sshenroll

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/forgeutah/forge-proxy/internal/web"
)

// allPages returns every enrollment page with a hostile fingerprint and
// login URL, so the escaping checks below have something to catch.
func allPages() map[string]page {
	const fp = `SHA256:abc"><script>alert(1)</script>`
	return map[string]page{
		"start":   startPage(fp, `/auth/login?return_to=x"><script>alert(2)</script>`),
		"success": successPage(fp),
		"invalid": invalidLinkPage(),
		"taken":   keyTakenPage(),
	}
}

// TestPages_ShareTheSignInDesign pins the contract with internal/web: the
// pages use the sign-in card's shell, and every asset they reference is one
// the auth host actually serves.
func TestPages_ShareTheSignInDesign(t *testing.T) {
	assets := web.AssetsFS()
	refRe := regexp.MustCompile(`(?:href|src)="(/[^"?]*\.(?:css|svg|webp|png))"`)
	for name, p := range allPages() {
		body := p.render()
		for _, class := range []string{"auth-stage", "auth-topbar", "va-card with-ascii", "logo-row", "eyebrow", "auth-foot"} {
			if !strings.Contains(body, `class="`+class+`"`) {
				t.Errorf("%s: missing the sign-in page's %q element", name, class)
			}
		}
		refs := refRe.FindAllStringSubmatch(body, -1)
		if len(refs) < 3 {
			t.Errorf("%s: expected the icon and both stylesheets, found %v", name, refs)
		}
		for _, m := range refs {
			if _, err := fs.Stat(assets, strings.TrimPrefix(m[1], "/")); err != nil {
				t.Errorf("%s: references %s, which the auth host does not serve", name, m[1])
			}
		}
	}
	// The classes the pages rely on beyond the React card's must exist.
	css, err := fs.ReadFile(assets, "styles/auth.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, sel := range []string{".card-head", ".card-stack", ".card-note", ".fp-block", ".pill-dot", "svg.forge-mark", "a.slack-btn"} {
		if !strings.Contains(string(css), sel) {
			t.Errorf("auth.css has no rule for %s", sel)
		}
	}
}

// TestPages_StrictCSPHolds: the policy forbids scripts and inline styles, so
// the markup must contain neither, and caller-supplied values stay escaped.
func TestPages_StrictCSPHolds(t *testing.T) {
	for name, p := range allPages() {
		w := httptest.NewRecorder()
		writePage(w, http.StatusOK, p)
		csp := w.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") || strings.Contains(csp, "script-src") {
			t.Errorf("%s: CSP = %q", name, csp)
		}
		// The URL holds a one-time token, so nothing of it may be told to
		// another site. But not no-referrer: see writePage.
		if w.Header().Get("Referrer-Policy") != "same-origin" {
			t.Errorf("%s: Referrer-Policy = %q, want same-origin", name, w.Header().Get("Referrer-Policy"))
		}
		body := w.Body.String()
		for _, banned := range []string{"<script", " style=", "<style", "javascript:", " onclick="} {
			if strings.Contains(body, banned) {
				t.Errorf("%s: markup contains %q, which the CSP would block or which is unescaped input", name, banned)
			}
		}
	}
}
