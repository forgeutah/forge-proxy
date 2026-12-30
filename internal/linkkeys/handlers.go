package linkkeys

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	regularrp "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go"
	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
	"golang.org/x/sync/singleflight"

	"github.com/forgeutah/forge-proxy/internal/auth"
	"github.com/forgeutah/forge-proxy/internal/config"
	"github.com/forgeutah/forge-proxy/internal/httplog"
	"github.com/forgeutah/forge-proxy/internal/session"
	"github.com/forgeutah/forge-proxy/internal/user"
)

// StartPath is where the proxy sends a member whose session needs the human
// check, with ?return_to= naming where they were going.
const StartPath = "/auth/linkkeys/start"

// LoginPath is where the sign-in page posts a LinkKeys account to sign in
// with it. Served only when LinkKeys sign-in is on.
const LoginPath = "/auth/linkkeys/login"

// pendingCookieName names the cookie holding the handle of a check in
// flight. The __Host- prefix pins it to the auth host. It is SameSite=None,
// unlike every other cookie here, because the way back from the member's
// home domain is a cross-site POST, which carries no other kind. The handle
// alone gets nobody anything: the check it names is settled only for the
// session that started it, and that session's cookie is Lax.
const pendingCookieName = "__Host-forge_lk_pending"

// pendingLifetime is how long a member has to get through their home
// domain's sign-in and back.
const pendingLifetime = 10 * time.Minute

// rpTimeout bounds the calls to the RP server within one request.
const rpTimeout = 45 * time.Second

// Handlers serves the /auth/linkkeys routes on the auth host: the trip a
// member makes through their LinkKeys home domain to get a human decision
// for their session.
type Handlers struct {
	cfg      *config.Config
	lk       *config.LinkKeys
	app      api.ApplicationRef
	rp       RP
	store    *Store
	users    *user.Store
	sessions *session.Store
	dns      TXTResolver
	now      func() time.Time

	// checks makes the verification of one round-trip happen once.
	checks singleflight.Group
}

// Options are what Handlers needs. Cfg.LinkKeys must be set. DNS and Now
// default to the system resolver and time.Now.
type Options struct {
	Cfg      *config.Config
	RP       RP
	Store    *Store
	Users    *user.Store
	Sessions *session.Store
	DNS      TXTResolver
	Now      func() time.Time
}

// New constructs the handlers.
func New(o Options) *Handlers {
	if o.DNS == nil {
		o.DNS = net.DefaultResolver
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Handlers{
		cfg: o.Cfg, lk: o.Cfg.LinkKeys, app: appRef(o.Cfg.LinkKeys), rp: o.RP, store: o.Store,
		users: o.Users, sessions: o.Sessions, dns: o.DNS, now: o.Now,
	}
}

// Mount registers the routes. start limits the route that begins a check,
// which costs a call to the RP server; callback limits the return, which
// costs several. A nil limiter skips limiting, which is for tests.
func (h *Handlers) Mount(mux *http.ServeMux, start, callback *httplog.RateLimiter) {
	limit := func(l *httplog.RateLimiter, f http.HandlerFunc) http.Handler {
		if l == nil {
			return f
		}
		return httplog.RateLimitMiddleware(l, f)
	}
	mux.Handle("GET "+StartPath, limit(start, h.HandleStart))
	if h.lk.SignIn {
		mux.Handle("POST "+LoginPath, limit(start, h.HandleLogin))
	}
	// The home domain returns with a POST. A GET is accepted too, as the
	// LinkKeys SDK does, for home domains a release behind.
	mux.Handle("POST /auth/linkkeys/callback", limit(callback, h.HandleCallback))
	mux.Handle("GET /auth/linkkeys/callback", limit(callback, h.HandleCallback))
	mux.HandleFunc("GET /auth/linkkeys/finish", h.HandleFinish)
	mux.HandleFunc("POST /auth/linkkeys/confirm", h.HandleConfirm)
}

// member returns the signed-in member and their session id, or false.
func (h *Handlers) member(r *http.Request) (*user.User, string, bool) {
	id, ok := session.Read(r)
	if !ok {
		return nil, "", false
	}
	sess, err := h.sessions.Get(r.Context(), id)
	if err != nil || sess == nil {
		return nil, "", false
	}
	u, err := h.users.Get(r.Context(), sess.UserID)
	if err != nil {
		return nil, "", false
	}
	return u, sess.ID, true
}

// HandleStart (GET /auth/linkkeys/start?return_to=…&account=…) begins a
// check for the signed-in member's session. It sends the browser to the
// member's LinkKeys home domain with a request, signed by the RP server, for
// a human decision.
//
// A member who has linked an account goes to that account's domain. One who
// has not is asked for theirs, as name@domain.
//
// Starting a check changes nothing a member did not ask for, so this is a
// plain GET: the link, when there is one to make, waits for HandleConfirm.
func (h *Handlers) HandleStart(w http.ResponseWriter, r *http.Request) {
	logger := httplog.FromContext(r.Context())
	q := r.URL.Query()
	returnTo := h.returnTo(q.Get("return_to"))

	u, sessionID, ok := h.member(r)
	if !ok {
		// Slack first. The app the member was headed for sends them back
		// here once they have a session.
		http.Redirect(w, r, "/?return_to="+url.QueryEscape(returnTo), http.StatusFound)
		return
	}

	var home, username string
	switch id, err := h.store.IdentityOf(r.Context(), u.ID); {
	case err == nil:
		home = id.Domain
	case errors.Is(err, ErrNotLinked):
		username, home = parseAccount(q.Get("account"))
		if home == "" {
			writePage(w, http.StatusOK, page{Title: "One more step", Ask: true, ReturnTo: returnTo, Domain: h.lk.RPDomain})
			return
		}
	default:
		logger.Error("linkkeys/start: identity lookup", "error", err.Error(), "user_id", u.ID)
		h.failed(w, http.StatusInternalServerError, returnTo)
		return
	}

	h.begin(w, r, pending{SessionID: sessionID, HomeDomain: home, ReturnTo: returnTo}, username)
}

// HandleLogin (POST /auth/linkkeys/login, form fields account and
// return_to) starts a sign-in with LinkKeys alone: no Slack session before,
// and none needed after. The person is sent to their home domain like a
// member taking the human check, and for the same decision. Being vouched
// for by the RP domain is what makes them a member, as being in the Slack
// workspace does on the other path.
//
// A POST with an Origin check, where HandleStart is a GET: this one ends in
// a new session, and another site that could start it could sign a visitor
// in to an account of its choosing.
func (h *Handlers) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != "https://"+h.cfg.AuthHost {
		httplog.FromContext(r.Context()).Warn("linkkeys/login: origin mismatch", "got", r.Header.Get("Origin"))
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	returnTo := h.returnTo(r.PostFormValue("return_to"))
	username, home := parseAccount(r.PostFormValue("account"))
	if home == "" {
		http.Redirect(w, r, "/?error=linkkeys_account&return_to="+url.QueryEscape(returnTo), http.StatusSeeOther)
		return
	}
	h.begin(w, r, pending{Login: true, HomeDomain: home, ReturnTo: returnTo}, username)
}

// begin has the RP server sign a request, records the round-trip, and sends
// the browser to the home domain. p says whose it is and where it ends.
func (h *Handlers) begin(w http.ResponseWriter, r *http.Request, p pending, username string) {
	logger := httplog.FromContext(r.Context())
	home, returnTo := p.HomeDomain, p.ReturnTo
	handle, err1 := randomToken()
	nonce, err2 := randomToken()
	if err := errors.Join(err1, err2); err != nil {
		logger.Error("linkkeys/start: crypto/rand", "error", err.Error())
		h.failed(w, http.StatusInternalServerError, returnTo)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), rpTimeout)
	defer cancel()
	origin := homeOrigin(ctx, h.dns, home)

	rpDomain, homeDomain := api.VerifyingPartyRpDomain, api.VerifyingPartyHomeDomain
	claims := &api.ClaimRequest{Required: []api.RequestedClaim{{
		ClaimType: claimIsHuman, Datatype: api.ClaimValueTypeBool, VerifiedBy: &rpDomain,
	}}}
	if p.Login {
		// A new member needs something to be called and, if they have
		// one, an address. Neither is required: a sign-in does not fail
		// for want of an email. One the home domain did not verify is
		// not wanted at all.
		claims.Optional = []api.RequestedClaim{
			{ClaimType: claimEmail, Datatype: api.ClaimValueTypeEmail, VerifiedBy: &homeDomain},
			{ClaimType: claimEmailVerified, Datatype: api.ClaimValueTypeBool, VerifiedBy: &homeDomain},
		}
	}
	signed, err := h.rp.SignRequest(ctx, api.RpSignRequest{
		CallbackUrl:     h.callbackURL(),
		Nonce:           nonce,
		RequestedClaims: claims,
	})
	if err != nil {
		logger.Error("linkkeys/start: sign-request", "error", err.Error())
		h.failed(w, http.StatusBadGateway, returnTo)
		return
	}
	form, err := regularrp.AuthorizeForm(origin, signed.SignedRequest, username)
	if err != nil {
		logger.Warn("linkkeys/start: authorize form", "error", err.Error(), "home", home)
		h.failed(w, http.StatusBadGateway, returnTo)
		return
	}

	p.Handle, p.Nonce, p.APIBase, p.ExpiresAt = handle, nonce, origin, h.now().Add(pendingLifetime)
	if err := h.store.start(r.Context(), p); err != nil {
		logger.Error("linkkeys/start: storing the pending check", "error", err.Error())
		h.failed(w, http.StatusInternalServerError, returnTo)
		return
	}
	logger.Info("linkkeys/start: round-trip started", "home", home, "sign_in", p.Login)

	http.SetCookie(w, regularrp.PendingLoginCookie(pendingCookieName, handle, pendingLifetime))
	if p.Login {
		// What was typed, to be remembered if this sign-in works.
		http.SetCookie(w, accountCookie(tryingCookieName, typedAccount(username, home), pendingLifetime))
	}
	writeOutbound(w, form.Action, form.Fields)
}

// HandleCallback (POST /auth/linkkeys/callback, form field encrypted_token)
// is where the home domain returns the browser. It only receives: the token
// is recorded against the pending round-trip named by the cookie, once, and
// the browser is answered at once with a page that moves on to HandleFinish.
//
// Nothing is checked or granted here, for two reasons. The session cookie is
// not on this request (it is a cross-site POST), so there is nobody to grant
// anything to. And the checking takes a second or two of calls to the RP
// server, which the member would spend looking at the home domain's blank
// hand-off page; this way they spend it on ours.
func (h *Handlers) HandleCallback(w http.ResponseWriter, r *http.Request) {
	logger := httplog.FromContext(r.Context())

	token, err := regularrp.CallbackEncryptedToken(r)
	if err != nil {
		logger.Warn("linkkeys/callback: token", "error", err.Error())
		h.failed(w, http.StatusBadRequest, "")
		return
	}
	c, err := r.Cookie(pendingCookieName)
	if err != nil || c.Value == "" {
		logger.Warn("linkkeys/callback: no pending cookie")
		h.failed(w, http.StatusBadRequest, "")
		return
	}
	if err := h.store.receive(r.Context(), c.Value, token); err != nil {
		logger.Warn("linkkeys/callback: pending round-trip", "error", err.Error())
		h.failed(w, http.StatusBadRequest, "")
		return
	}
	writeInbound(w, finishPath)
}

const finishPath = "/auth/linkkeys/finish"

// check verifies the token a round-trip received, if it has not been
// verified yet, and reports whether the request may go on. When it may not,
// the response has been written.
//
// The caller's right to the round-trip is settled first, before any call to
// the RP server is spent on it: a human check belongs to the session that
// started it, and a sign-in is honoured only while sign-in is on. Then, in
// order:
//
//  1. Have the RP server decrypt the token and verify the assertion against
//     the keys of the home domain the member was sent to.
//  2. Check the assertion: from that domain, addressed to our RP domain and
//     our application, carrying our nonce, not expired.
//  3. Fetch the claims. Require exactly one is_human claim and a refresh
//     ticket granted to this application, account and login.
//  4. Check the claim: true, unexpired, and signed by the RP domain.
//
// A round-trip that fails any of it is over; the member can start another.
func (h *Handlers) check(w http.ResponseWriter, r *http.Request, handle string) bool {
	logger := httplog.FromContext(r.Context())
	p, _, err := h.store.received(r.Context(), handle)
	if errors.Is(err, errNoPending) {
		return true // nothing waiting: already verified, or nothing at all
	}
	if err != nil {
		logger.Error("linkkeys/finish: pending lookup", "error", err.Error())
		h.failed(w, http.StatusInternalServerError, "")
		return false
	}
	if p.Login {
		if !h.lk.SignIn {
			h.failed(w, http.StatusBadRequest, "")
			return false
		}
	} else if _, sessionID, ok := h.member(r); !ok {
		logger.Warn("linkkeys/finish: no session")
		h.failed(w, http.StatusUnauthorized, "")
		return false
	} else if sessionID != p.SessionID {
		logger.Warn("linkkeys/finish: not the session that started the check")
		h.failed(w, http.StatusBadRequest, "")
		return false
	}

	// One verification per round-trip, however many requests ask: a
	// reload while the first is still at it waits for the same answer.
	_, err, _ = h.checks.Do(handle, func() (any, error) {
		ctx := context.WithoutCancel(r.Context())
		p, token, err := h.store.received(ctx, handle)
		if errors.Is(err, errNoPending) {
			return nil, nil // another request got there first
		}
		if err != nil {
			return nil, err
		}
		res, err := h.verify(ctx, p, token)
		if err != nil {
			if dropErr := h.store.dropPending(ctx, handle); dropErr != nil {
				logger.Error("linkkeys/finish: dropping the pending round-trip", "error", dropErr.Error())
			}
			return nil, err
		}
		return nil, h.store.verified(ctx, handle, *res)
	})
	if err == nil {
		return true
	}
	clearPending(w)
	switch {
	case errors.Is(err, errDenied):
		logger.Info("linkkeys/finish: not vouched for", "home", p.HomeDomain)
		writePage(w, http.StatusForbidden, page{
			Title:    "Not vouched for yet",
			Message:  "Your LinkKeys sign-in worked, but nobody Forge trusts has vouched for that account yet. Ask a Forge member who knows you to vouch for you in LinkKeys, then try again.",
			RetryURL: h.retryURL(p),
		})
	case errors.Is(err, errRefused):
		logger.Warn("linkkeys/finish: refused", "error", err.Error(), "home", p.HomeDomain)
		h.failedRetry(w, http.StatusForbidden, h.retryURL(p))
	default:
		logger.Error("linkkeys/finish: could not verify", "error", err.Error(), "home", p.HomeDomain)
		h.failedRetry(w, http.StatusBadGateway, h.retryURL(p))
	}
	return false
}

// errRefused marks a callback that does not hold together: the wrong
// domain, audience, application or nonce, or a malformed answer.
var errRefused = errors.New("linkkeys: callback refused")

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errRefused, fmt.Sprintf(format, args...))
}

// verify runs steps 2 to 5 of HandleCallback. It returns errDenied when
// everything holds except that the RP domain does not vouch for the account,
// errRefused when the callback itself is wrong, and anything else when the
// RP server could not be asked.
func (h *Handlers) verify(ctx context.Context, p *pending, token string) (*result, error) {
	ctx, cancel := context.WithTimeout(ctx, rpTimeout)
	defer cancel()
	now := h.now()

	// rpErr sorts an RP call's error: the server saying no is a refusal,
	// the server failing is not.
	rpErr := func(op string, err error) error {
		if refused(err) {
			return refuse("%s: %v", op, err)
		}
		return fmt.Errorf("linkkeys: %s: %w", op, err)
	}

	dec, err := h.rp.DecryptToken(ctx, api.RpDecryptRequest{EncryptedToken: token})
	if err != nil {
		return nil, rpErr("decrypt-token", err)
	}
	ver, err := h.rp.VerifyAssertion(ctx, api.RpVerifyRequest{
		SignedAssertion: dec.SignedAssertion,
		ExpectedDomain:  p.HomeDomain,
	})
	if err != nil {
		return nil, rpErr("verify-assertion", err)
	}
	a := ver.Assertion
	switch {
	// The call succeeding is not the assertion verifying: this flag is.
	case !ver.Verified:
		return nil, refuse("assertion not verified")
	case a.Domain != p.HomeDomain:
		return nil, refuse("assertion from another domain")
	case a.Audience != h.lk.RPDomain:
		return nil, refuse("assertion for another audience")
	case a.Application != h.app:
		return nil, refuse("assertion for another application")
	case subtle.ConstantTimeCompare([]byte(a.Nonce), []byte(p.Nonce)) != 1:
		return nil, refuse("nonce mismatch")
	case !now.Before(a.ExpiresAt):
		return nil, refuse("assertion expired")
	case a.UserId == "":
		return nil, refuse("assertion names no account")
	}

	info, err := h.rp.UserinfoFetch(ctx, api.RpUserInfoRequest{
		Token:   dec.SignedAssertion,
		ApiBase: p.APIBase,
		Domain:  p.HomeDomain,
	})
	if err != nil {
		// The RP server enforces the required claim itself, and answers
		// that the account has none with this code.
		var app *api.RPCApplicationError[api.RpError]
		if errors.As(err, &app) && app.Value.Code == api.RpErrorCodeRequiredClaimUnverified {
			return nil, errDenied
		}
		return nil, rpErr("userinfo-fetch", err)
	}
	if info.UserId != a.UserId || info.Domain != a.Domain {
		return nil, refuse("userinfo about another account")
	}
	var claims []api.Claim
	for _, c := range info.Claims {
		if c.ClaimType == claimIsHuman {
			claims = append(claims, c)
		}
	}
	if len(claims) == 0 || info.HumanRefresh == nil {
		return nil, errDenied
	}
	if len(claims) != 1 {
		return nil, refuse("%d is_human claims", len(claims))
	}
	ticket := *info.HumanRefresh
	if !ticketFits(ticket, h.app, a.UserId, a.Domain, a.Nonce, now) {
		return nil, refuse("refresh ticket granted to another application, account or login")
	}

	until, err := humanUntil(ctx, h.rp, h.lk.RPDomain, a.Domain, a.UserId, claims[0], now)
	if err != nil {
		return nil, err
	}
	if ticket.Grant.ExpiresAt.Before(until) {
		until = ticket.Grant.ExpiresAt
	}
	raw, err := api.EncodeHumanRefreshTicket(ticket)
	if err != nil {
		return nil, fmt.Errorf("linkkeys: encode ticket: %w", err)
	}
	res := &result{
		LKUserID: a.UserId, HumanUntil: until, Ticket: raw, TicketExpires: ticket.Grant.ExpiresAt,
	}
	if a.DisplayName != nil {
		res.DisplayName = *a.DisplayName
	}
	if p.Login {
		res.Email = h.verifiedEmail(ctx, a.Domain, a.UserId, info.Claims)
	}
	return res, nil
}

const (
	claimEmail         = "email"
	claimEmailVerified = "email_verified"
)

// verifiedEmail returns the address in the claims, provided the account's
// home domain verified it: an email claim and an email_verified claim saying
// true, both carrying that domain's valid signature. Anything short of that
// is no address, which a sign-in can do without.
func (h *Handlers) verifiedEmail(ctx context.Context, home, id string, claims []api.Claim) string {
	var email, flag *api.Claim
	for i, c := range claims {
		switch {
		case c.UserId != id:
		case c.ClaimType == claimEmail && email == nil:
			email = &claims[i]
		case c.ClaimType == claimEmailVerified && flag == nil:
			flag = &claims[i]
		}
	}
	if email == nil || flag == nil || string(flag.ClaimValue) != "true" {
		return ""
	}
	addr := string(email.ClaimValue)
	if len(addr) > 254 || !emailRe.MatchString(addr) {
		return ""
	}
	resp, err := h.rp.VerifyClaims(ctx, api.RpVerifyClaimsRequest{
		SubjectDomain: home, UserId: id, Claims: []api.Claim{*email, *flag},
	})
	if err != nil || len(resp.Checks) != 2 ||
		resp.Checks[0].ClaimId != email.ClaimId || resp.Checks[1].ClaimId != flag.ClaimId ||
		!regularrp.VerifiedBy(resp.Checks[0], home) || !regularrp.VerifiedBy(resp.Checks[1], home) {
		return ""
	}
	return strings.ToLower(addr)
}

// emailRe is loose on purpose: it keeps out what could not be an address or
// could break a header, and leaves the rest to the domain that verified it.
var emailRe = regexp.MustCompile(`^[^\s@<>,;"\x00-\x1f\x7f]+@[^\s@<>,;"\x00-\x1f\x7f]+\.[^\s@<>,;"\x00-\x1f\x7f]+$`)

// HandleFinish (GET /auth/linkkeys/finish) is the same-site end of the trip:
// the session cookie is on this request. It checks what the home domain
// sent back (see check) and settles the result.
//
// A sign-in ends in a session. A human check is released only to the session
// that started it: when the account is the one the member has linked, the
// session gets its decision and the member goes on to where they were
// headed; when the member has linked none yet, they are asked to confirm
// the link first.
func (h *Handlers) HandleFinish(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(pendingCookieName); err == nil && c.Value != "" {
		if !h.check(w, r, c.Value) {
			return
		}
		if h.lk.SignIn {
			if p, err := h.store.verifiedLogin(r.Context(), c.Value); err == nil {
				h.finishLogin(w, r, p)
				return
			}
		}
	}
	u, p, ok := h.claim(w, r)
	if !ok {
		return
	}
	logger := httplog.FromContext(r.Context())

	id, err := h.store.IdentityOf(r.Context(), u.ID)
	switch {
	case err == nil && id.LKUserID == p.LKUserID && id.Domain == p.HomeDomain:
		h.settle(w, r, u, p, false)
	case err == nil:
		logger.Warn("linkkeys/finish: not the linked account", "user_id", u.ID)
		h.abandon(w, r, p, page{
			Title:    "Not your linked account",
			Message:  "You signed in to a LinkKeys account other than the one linked to your Forge account. Sign in to the linked one, or ask a Forge admin to change the link.",
			RetryURL: h.startURL(p.ReturnTo),
		})
	case !errors.Is(err, ErrNotLinked):
		logger.Error("linkkeys/finish: identity lookup", "error", err.Error(), "user_id", u.ID)
		h.failed(w, http.StatusInternalServerError, p.ReturnTo)
	default:
		if _, err := h.store.ownerOf(r.Context(), p.LKUserID, p.HomeDomain); !errors.Is(err, ErrNotLinked) {
			h.conflict(w, r, u, p)
			return
		}
		writePage(w, http.StatusOK, page{
			Title: "Link your LinkKeys account", Confirm: true,
			DisplayName: p.DisplayName, Account: subject(p.LKUserID, p.HomeDomain), Member: memberLabel(u),
		})
	}
}

// finishLogin ends a sign-in: it finds or makes the member the LinkKeys
// account belongs to and gives the browser a session, which starts out
// holding the human decision the sign-in just earned.
//
// An account some member linked for the human check signs in as that member.
// Any other becomes a member of its own, known by the account alone: no
// Slack identity, no roles, and an email only if the home domain verified
// one that no other member has.
func (h *Handlers) finishLogin(w http.ResponseWriter, r *http.Request, p *pending) {
	logger := httplog.FromContext(r.Context())
	ctx := r.Context()
	retry := h.retryURL(p)
	account := subject(p.LKUserID, p.HomeDomain)

	var u *user.User
	owner, err := h.store.ownerOf(ctx, p.LKUserID, p.HomeDomain)
	if err == nil {
		if u, err = h.users.Get(ctx, owner); err == nil && u.LinkKeysAccount == "" {
			// A Slack member's linked account: their profile is Slack's.
			err = h.users.TouchLastLogin(ctx, u.ID)
		}
	}
	link := false
	if errors.Is(err, ErrNotLinked) || (err == nil && u.LinkKeysAccount != "") {
		name := cleanName(p.DisplayName)
		if name == "" {
			name = "LinkKeys member"
		}
		u, err = h.users.UpsertFromLinkKeys(ctx, account, name, p.Email)
		link = true
	}
	if err != nil {
		logger.Error("linkkeys/login: member", "error", err.Error())
		h.failedRetry(w, http.StatusInternalServerError, retry)
		return
	}

	sess, err := h.sessions.Create(ctx, u.ID, r.Header.Get("User-Agent"), httplog.ClientIP(r))
	if err != nil {
		logger.Error("linkkeys/login: session create", "error", err.Error(), "user_id", u.ID)
		h.failedRetry(w, http.StatusInternalServerError, retry)
		return
	}
	p.SessionID = sess.ID
	if err := h.store.settle(ctx, p, u.ID, link); err != nil {
		// Without the sign-in settled there is no sign-in: take the
		// session back rather than leave one nobody was handed.
		if delErr := h.sessions.Delete(ctx, sess.ID); delErr != nil {
			logger.Error("linkkeys/login: deleting the session", "error", delErr.Error())
		}
		logger.Error("linkkeys/login: settling", "error", err.Error(), "user_id", u.ID)
		clearPending(w)
		h.failedRetry(w, http.StatusInternalServerError, retry)
		return
	}
	logger.Info("linkkeys/login: sign-in succeeded",
		"user_id", u.ID, "account", account, "session_id", httplog.SessionID(sess.ID))
	clearPending(w)
	remember(w, r, p.HomeDomain)
	session.Set(w, sess.ID, sess.ExpiresAt, h.cfg.CookieDomain)
	http.Redirect(w, r, h.returnTo(p.ReturnTo), http.StatusSeeOther)
}

// HandleConfirm (POST /auth/linkkeys/confirm) is the member saying yes to
// the link HandleFinish asked about. Same-origin only: the Origin header is
// checked, and the Lax session cookie is not sent on another site's POST.
func (h *Handlers) HandleConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != "https://"+h.cfg.AuthHost {
		httplog.FromContext(r.Context()).Warn("linkkeys/confirm: origin mismatch", "got", r.Header.Get("Origin"))
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	u, p, ok := h.claim(w, r)
	if !ok {
		return
	}
	h.settle(w, r, u, p, true)
}

// claim returns the signed-in member and the verified check their session
// started, or writes the refusal.
func (h *Handlers) claim(w http.ResponseWriter, r *http.Request) (*user.User, *pending, bool) {
	logger := httplog.FromContext(r.Context())
	u, sessionID, ok := h.member(r)
	if !ok {
		logger.Warn("linkkeys: finishing without a session")
		h.failed(w, http.StatusUnauthorized, "")
		return nil, nil, false
	}
	c, err := r.Cookie(pendingCookieName)
	if err != nil || c.Value == "" {
		h.failed(w, http.StatusBadRequest, "")
		return nil, nil, false
	}
	p, err := h.store.verifiedFor(r.Context(), c.Value, sessionID)
	if err != nil {
		if !errors.Is(err, errNoPending) {
			logger.Error("linkkeys: pending lookup", "error", err.Error())
		} else {
			logger.Warn("linkkeys: no verified check for this session", "user_id", u.ID)
		}
		h.failed(w, http.StatusBadRequest, "")
		return nil, nil, false
	}
	return u, p, true
}

// settle gives the session its decision, linking the account first when
// link is set, and sends the member on.
func (h *Handlers) settle(w http.ResponseWriter, r *http.Request, u *user.User, p *pending, link bool) {
	logger := httplog.FromContext(r.Context())
	switch err := h.store.settle(r.Context(), p, u.ID, link); {
	case errors.Is(err, ErrLinkConflict):
		h.conflict(w, r, u, p)
		return
	case err != nil:
		logger.Error("linkkeys: settling the check", "error", err.Error(), "user_id", u.ID)
		h.failed(w, http.StatusInternalServerError, p.ReturnTo)
		return
	}
	if link {
		logger.Info("linkkeys: account linked", "user_id", u.ID, "account", subject(p.LKUserID, p.HomeDomain))
	}
	logger.Info("linkkeys: session is human", "user_id", u.ID, "session_id", httplog.SessionID(p.SessionID))
	clearPending(w)
	// The stored value was validated at start; validate again rather than
	// trust the row.
	http.Redirect(w, r, h.returnTo(p.ReturnTo), http.StatusSeeOther)
}

func (h *Handlers) conflict(w http.ResponseWriter, r *http.Request, u *user.User, p *pending) {
	httplog.FromContext(r.Context()).Warn("linkkeys: conflicting link refused", "user_id", u.ID)
	h.abandon(w, r, p, page{
		Title:   "Already linked",
		Message: "That LinkKeys account is linked to another Forge account, or yours is linked to another LinkKeys account. Ask a Forge admin if this is wrong.",
	})
}

// abandon ends a verified check without settling it.
func (h *Handlers) abandon(w http.ResponseWriter, r *http.Request, p *pending, pg page) {
	if err := h.store.dropPending(r.Context(), p.Handle); err != nil {
		httplog.FromContext(r.Context()).Error("linkkeys: dropping the pending check", "error", err.Error())
	}
	clearPending(w)
	writePage(w, http.StatusForbidden, pg)
}

// failed writes the page for a check that did not complete. It says no more
// than that: the log has the reason.
func (h *Handlers) failed(w http.ResponseWriter, status int, returnTo string) {
	retry := ""
	if returnTo != "" {
		retry = h.startURL(returnTo)
	}
	h.failedRetry(w, status, retry)
}

func (h *Handlers) failedRetry(w http.ResponseWriter, status int, retryURL string) {
	writePage(w, status, page{
		Title:    "LinkKeys did not complete",
		Message:  "Something went wrong on the way through LinkKeys. Nothing was changed.",
		RetryURL: retryURL,
	})
}

// retryURL is where a round-trip that failed can be started again: the
// sign-in page for a sign-in, the check's start for a check.
func (h *Handlers) retryURL(p *pending) string {
	if p.Login {
		return "/?return_to=" + url.QueryEscape(h.returnTo(p.ReturnTo))
	}
	return h.startURL(p.ReturnTo)
}

func (h *Handlers) callbackURL() string {
	return "https://" + h.cfg.AuthHost + "/auth/linkkeys/callback"
}

func (h *Handlers) startURL(returnTo string) string {
	return StartPath + "?return_to=" + url.QueryEscape(h.returnTo(returnTo))
}

// returnTo validates a destination the way /auth/login does, and falls back
// to the default landing URL.
func (h *Handlers) returnTo(raw string) string {
	if v, err := auth.Validate(raw, h.cfg.BaseDomain); err == nil {
		return v
	}
	if h.cfg.DefaultLandingURL != "" {
		return h.cfg.DefaultLandingURL
	}
	return "https://" + h.cfg.AuthHost + "/"
}

// parseAccount reads what a member typed for their LinkKeys account:
// name@domain, or a domain alone. The domain comes back empty unless it is
// a well-formed DNS name.
func parseAccount(raw string) (username, domain string) {
	raw = strings.TrimSpace(raw)
	if i := strings.LastIndex(raw, "@"); i >= 0 {
		username, raw = raw[:i], raw[i+1:]
	}
	domain = strings.ToLower(raw)
	if !config.ValidDomain(domain) {
		return "", ""
	}
	return username, domain
}

// cleanName makes a display name from another domain fit to store and to
// send upstream in a header: no control characters, and not endless.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120])
	}
	return s
}

func memberLabel(u *user.User) string {
	switch {
	case u.Name != "" && u.Email != "":
		return u.Name + " (" + u.Email + ")"
	case u.Email != "":
		return u.Email
	}
	return u.Name
}

func randomToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func clearPending(w http.ResponseWriter) {
	c := regularrp.PendingLoginCookie(pendingCookieName, "", 0)
	c.MaxAge = -1
	http.SetCookie(w, c)
}
