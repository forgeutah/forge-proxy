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
	"strings"
	"time"

	regularrp "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go"
	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"

	"github.com/forgeutah/forge-proxy/internal/auth"
	"github.com/forgeutah/forge-proxy/internal/config"
	"github.com/forgeutah/forge-proxy/internal/httplog"
	"github.com/forgeutah/forge-proxy/internal/session"
	"github.com/forgeutah/forge-proxy/internal/user"
)

// StartPath is where the proxy sends a member whose session needs the human
// check, with ?return_to= naming where they were going.
const StartPath = "/auth/linkkeys/start"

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
			writePage(w, http.StatusOK, page{Title: "One more step", Ask: true, ReturnTo: returnTo})
			return
		}
	default:
		logger.Error("linkkeys/start: identity lookup", "error", err.Error(), "user_id", u.ID)
		h.failed(w, http.StatusInternalServerError, returnTo)
		return
	}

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

	party := api.VerifyingPartyRpDomain
	signed, err := h.rp.SignRequest(ctx, api.RpSignRequest{
		CallbackUrl: h.callbackURL(),
		Nonce:       nonce,
		RequestedClaims: &api.ClaimRequest{Required: []api.RequestedClaim{{
			ClaimType: claimIsHuman, Datatype: api.ClaimValueTypeBool, VerifiedBy: &party,
		}}},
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

	if err := h.store.start(r.Context(), pending{
		Handle: handle, SessionID: sessionID, Nonce: nonce, HomeDomain: home,
		APIBase: origin, ReturnTo: returnTo, ExpiresAt: h.now().Add(pendingLifetime),
	}); err != nil {
		logger.Error("linkkeys/start: storing the pending check", "error", err.Error())
		h.failed(w, http.StatusInternalServerError, returnTo)
		return
	}
	logger.Info("linkkeys/start: check started", "user_id", u.ID, "home", home)

	http.SetCookie(w, regularrp.PendingLoginCookie(pendingCookieName, handle, pendingLifetime))
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("X-Frame-Options", "DENY")
	hd.Set("Referrer-Policy", "no-referrer")
	_, _ = w.Write([]byte(form.HTML()))
}

// HandleCallback (POST /auth/linkkeys/callback, form field encrypted_token)
// is where the home domain returns the browser. It verifies what came back
// and holds the result for the session that started the check.
//
// That session's cookie is not on this request (it is a cross-site POST), so
// nothing is granted here. In order:
//
//  1. Take the pending check named by the cookie. A handle is taken once.
//  2. Have the RP server decrypt the token and verify the assertion against
//     the keys of the home domain the member was sent to.
//  3. Check the assertion: from that domain, addressed to our RP domain and
//     our application, carrying our nonce, not expired.
//  4. Fetch the claims. Require exactly one is_human claim and a refresh
//     ticket granted to this application, account and login.
//  5. Check the claim: true, unexpired, and signed by the RP domain.
//
// Then the browser is sent, same-site, to HandleFinish.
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
	p, err := h.store.take(r.Context(), c.Value)
	if err != nil {
		logger.Warn("linkkeys/callback: pending check", "error", err.Error())
		h.failed(w, http.StatusBadRequest, "")
		return
	}

	res, err := h.verify(r.Context(), p, token)
	if err != nil {
		// A check that failed is over. The member can start another.
		if dropErr := h.store.dropPending(r.Context(), p.Handle); dropErr != nil {
			logger.Error("linkkeys/callback: dropping the pending check", "error", dropErr.Error())
		}
		clearPending(w)
		switch {
		case errors.Is(err, errDenied):
			logger.Info("linkkeys/callback: not vouched for", "home", p.HomeDomain)
			writePage(w, http.StatusForbidden, page{
				Title:    "Not vouched for yet",
				Message:  "Your LinkKeys sign-in worked, but nobody Forge trusts has vouched for that account yet. Ask a Forge member who knows you to vouch for you in LinkKeys, then try again.",
				RetryURL: h.startURL(p.ReturnTo),
			})
		case errors.Is(err, errRefused):
			logger.Warn("linkkeys/callback: refused", "error", err.Error(), "home", p.HomeDomain)
			h.failed(w, http.StatusForbidden, p.ReturnTo)
		default:
			logger.Error("linkkeys/callback: could not verify", "error", err.Error(), "home", p.HomeDomain)
			h.failed(w, http.StatusBadGateway, p.ReturnTo)
		}
		return
	}
	if err := h.store.verified(r.Context(), p.Handle, *res); err != nil {
		logger.Error("linkkeys/callback: storing the result", "error", err.Error())
		h.failed(w, http.StatusInternalServerError, p.ReturnTo)
		return
	}
	http.Redirect(w, r, "/auth/linkkeys/finish", http.StatusSeeOther)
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
	return res, nil
}

// HandleFinish (GET /auth/linkkeys/finish) is the same-site end of the trip:
// the session cookie is on this request, and the verified check is released
// only to the session that started it.
//
// When the account is the one the member has linked, the session gets its
// decision and the member goes on to where they were headed. When the member
// has linked none yet, they are asked to confirm the link first.
func (h *Handlers) HandleFinish(w http.ResponseWriter, r *http.Request) {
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
	pg := page{
		Title:   "Human check did not complete",
		Message: "Something went wrong on the way through LinkKeys. Nothing was changed.",
	}
	if returnTo != "" {
		pg.RetryURL = h.startURL(returnTo)
	}
	writePage(w, status, pg)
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
