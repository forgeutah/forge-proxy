package linkkeys

import (
	"encoding/base64"
	"net/http"
	"time"
)

// The sign-in page remembers the LinkKeys account a browser last signed in
// with and puts it back in the box, the way a browser remembers a username.
//
// It is kept in a cookie, not in the page's storage, so that only a sign-in
// that worked is remembered: the server knows when one has, and the page
// does not. What was typed rides along in a short-lived cookie while the
// person is at their home domain, and is kept for good only when they come
// back signed in.
//
// The account is a name, not a secret, and getting it gets nobody in. It is
// still only ever sent to this host, and no script can read the cookie: the
// page gets the name from /auth/me.

const (
	// rememberCookieName holds the account of the last sign-in that worked.
	rememberCookieName = "__Host-forge_lk_account"
	// tryingCookieName holds the account of a sign-in in flight.
	tryingCookieName = "__Host-forge_lk_trying"
	// rememberFor is how long an account is remembered after its last
	// sign-in.
	rememberFor = 365 * 24 * time.Hour
	// maxAccount bounds what is read back from a cookie: a name and a
	// domain are never longer.
	maxAccount = 320
)

// accountCookie is a cookie holding an account. The __Host- prefix pins it
// to the auth host, and Lax keeps it off other sites' requests. An empty
// account clears it.
func accountCookie(name, account string, life time.Duration) *http.Cookie {
	c := &http.Cookie{
		Name:     name,
		Value:    base64.RawURLEncoding.EncodeToString([]byte(account)),
		Path:     "/",
		MaxAge:   int(life / time.Second),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	if account == "" {
		c.Value, c.MaxAge = "", -1
	}
	return c
}

// typedAccount is an account as it is remembered: what parseAccount read,
// put back together.
func typedAccount(username, home string) string {
	if username == "" {
		return home
	}
	return username + "@" + home
}

// readAccount returns the account a cookie holds, or "" if it holds nothing
// that reads as one. A cookie is whatever the browser sends, so it is read
// as strictly as the form's field is.
func readAccount(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil || c.Value == "" || len(c.Value) > 2*maxAccount {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) > maxAccount {
		return ""
	}
	username, home := parseAccount(string(raw))
	if home == "" {
		return ""
	}
	for _, r := range username {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return typedAccount(username, home)
}

// RememberedAccount is the LinkKeys account this browser last signed in
// with, as it was typed, or "" when there is none. The sign-in page puts it
// in the account box.
func RememberedAccount(r *http.Request) string {
	return readAccount(r, rememberCookieName)
}

// remember keeps the account of the sign-in that just worked, if it is the
// one this browser set out with: home is where the sign-in went.
func remember(w http.ResponseWriter, r *http.Request, home string) {
	account := readAccount(r, tryingCookieName)
	http.SetCookie(w, accountCookie(tryingCookieName, "", 0))
	if account == "" {
		return
	}
	if _, typedHome := parseAccount(account); typedHome != home {
		return
	}
	http.SetCookie(w, accountCookie(rememberCookieName, account, rememberFor))
}
