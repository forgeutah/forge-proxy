package linkkeys

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"

	"github.com/forgeutah/forge-proxy/internal/config"
	"github.com/forgeutah/forge-proxy/internal/db"
	"github.com/forgeutah/forge-proxy/internal/session"
	"github.com/forgeutah/forge-proxy/internal/user"
)

const (
	testOrigin   = "https://auth.forgeutah.tech"
	testRPDomain = "forgeutah.tech"
	testHome     = "catalystlinkkeys.com"
	testAppAcct  = "0198c3de-371b-7191-b62f-e080c07ba053"
	lkFoo        = "11111111-1111-4111-8111-111111111111"
	lkOther      = "22222222-2222-4222-8222-222222222222"
)

var testApp = api.ApplicationRef{SubjectUserId: testAppAcct, SubjectDomain: testRPDomain, ApplicationId: "forge-proxy"}

// fakeRP is the RP server. What it answers for a token comes from logins,
// which a test fills in and bends; its refresh-human and verify-claims
// answers come from the fields below.
type fakeRP struct {
	now func() time.Time

	signed []api.RpSignRequest
	logins map[string]*login

	// signers are the domains whose signatures verify-claims reports as
	// valid on any claim. The RP domain, unless a test says otherwise.
	signers   []string
	verifyErr error

	// decrypts counts decrypt-token calls: the first call of every
	// verification, so also a count of verifications started.
	decrypts int

	// refresh answers refresh-human. Nil refuses.
	refresh   func(api.HumanRefreshTicket) (api.Claim, error)
	refreshes int
}

// login is one sign-in at a home domain as the RP server reports it.
type login struct {
	verified  bool
	assertion api.IdentityAssertion
	info      api.UserInfo
	infoErr   error
}

func rpRefusal(code api.RpErrorCode) error {
	return &api.RPCApplicationError[api.RpError]{Value: api.RpError{Code: code, Message: "no"}}
}

func (f *fakeRP) SignRequest(_ context.Context, req api.RpSignRequest) (api.RpSignResponse, error) {
	f.signed = append(f.signed, req)
	return api.RpSignResponse{SignedRequest: "signed:" + req.Nonce}, nil
}

func (f *fakeRP) DecryptToken(_ context.Context, req api.RpDecryptRequest) (api.RpDecryptResponse, error) {
	f.decrypts++
	if _, ok := f.logins[req.EncryptedToken]; !ok {
		return api.RpDecryptResponse{}, rpRefusal(api.RpErrorCodeBadRequest)
	}
	return api.RpDecryptResponse{SignedAssertion: req.EncryptedToken}, nil
}

func (f *fakeRP) VerifyAssertion(_ context.Context, req api.RpVerifyRequest) (api.RpVerifyResponse, error) {
	l := f.logins[req.SignedAssertion]
	return api.RpVerifyResponse{Assertion: l.assertion, Verified: l.verified}, nil
}

func (f *fakeRP) UserinfoFetch(_ context.Context, req api.RpUserInfoRequest) (api.UserInfo, error) {
	l := f.logins[req.Token]
	return l.info, l.infoErr
}

func (f *fakeRP) VerifyClaims(_ context.Context, req api.RpVerifyClaimsRequest) (api.RpVerifyClaimsResponse, error) {
	if f.verifyErr != nil {
		return api.RpVerifyClaimsResponse{}, f.verifyErr
	}
	var out api.RpVerifyClaimsResponse
	for _, c := range req.Claims {
		check := api.ClaimCheck{ClaimId: c.ClaimId, ClaimType: c.ClaimType, ClaimStatus: api.ClaimCheckStatusValid, Verified: true}
		for _, d := range f.signers {
			check.SigningDomains = append(check.SigningDomains, api.DomainSignatureCheck{Domain: d, Status: api.ClaimCheckStatusValid})
		}
		out.Checks = append(out.Checks, check)
	}
	return out, nil
}

func (f *fakeRP) RefreshHuman(_ context.Context, t api.HumanRefreshTicket) (api.Claim, error) {
	f.refreshes++
	if f.refresh == nil {
		return api.Claim{}, rpRefusal(api.RpErrorCodeRequiredClaimUnverified)
	}
	return f.refresh(t)
}

// humanClaim is an is_human=true claim about id, good for five minutes.
func (f *fakeRP) humanClaim(id string) api.Claim {
	exp := f.now().Add(5 * time.Minute)
	return api.Claim{ClaimId: "claim-" + id, UserId: id, ClaimType: claimIsHuman, ClaimValue: []byte("true"), ExpiresAt: &exp}
}

type fakeDNS map[string][]string

func (d fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := d[name]; ok {
		return v, nil
	}
	return nil, errors.New("no such record")
}

type fixture struct {
	t        *testing.T
	db       *db.DB
	mux      *http.ServeMux
	rp       *fakeRP
	dns      fakeDNS
	store    *Store
	gate     *Gate
	users    *user.Store
	sessions *session.Store
	now      time.Time
}

func newFixture(t *testing.T) *fixture { return newFixtureWith(t, true) }

// newFixtureWith builds the rig with LinkKeys sign-in on or off.
func newFixtureWith(t *testing.T, signIn bool) *fixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, err := db.Open(ctx, filepath.Join(t.TempDir(), "forge.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	f := &fixture{t: t, db: d, dns: fakeDNS{}, now: time.Now().Truncate(time.Second)}
	clock := func() time.Time { return f.now }
	f.rp = &fakeRP{now: clock, logins: map[string]*login{}, signers: []string{testRPDomain}}
	lk := &config.LinkKeys{RPDomain: testRPDomain, AppAccountID: testAppAcct, AppID: "forge-proxy", SignIn: signIn}
	cfg := &config.Config{
		BaseDomain:        "forgeutah.tech",
		AuthHost:          "auth.forgeutah.tech",
		CookieDomain:      ".forgeutah.tech",
		DefaultLandingURL: "https://auth.forgeutah.tech/",
		LinkKeys:          lk,
	}
	f.users = user.New(d, nil)
	f.sessions = session.New(d, session.Options{
		Lifetime: 30 * 24 * time.Hour, IdleTimeout: 14 * 24 * time.Hour, CookieDomain: cfg.CookieDomain, Now: clock,
	})
	f.store = NewStore(d, clock)
	f.gate = NewGate(lk, f.rp, f.store, clock)
	f.mux = http.NewServeMux()
	New(Options{
		Cfg: cfg, RP: f.rp, Store: f.store, Users: f.users, Sessions: f.sessions, DNS: f.dns, Now: clock,
	}).Mount(f.mux, nil, nil)
	return f
}

// member is a Forge member with one live session.
type member struct {
	user    *user.User
	session string
	cookie  *http.Cookie
}

func (f *fixture) member(slackID string) member {
	f.t.Helper()
	u, err := f.users.UpsertFromOIDC(context.Background(), user.OIDCClaims{
		SlackUserID: slackID, SlackTeamID: "T_FORGE", Email: strings.ToLower(slackID) + "@example.com", Name: slackID,
	})
	if err != nil {
		f.t.Fatalf("upsert user: %v", err)
	}
	return f.newSession(u)
}

func (f *fixture) newSession(u *user.User) member {
	f.t.Helper()
	sess, err := f.sessions.Create(context.Background(), u.ID, "test", "127.0.0.1")
	if err != nil {
		f.t.Fatalf("session create: %v", err)
	}
	return member{user: u, session: sess.ID, cookie: &http.Cookie{Name: session.CookieName, Value: sess.ID}}
}

func (f *fixture) do(req *http.Request, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	return rec
}

func cookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// trip is one check in flight: the pending cookie and the nonce that went
// into the signed request.
type trip struct {
	pending *http.Cookie
	nonce   string
}

// start begins a check for m and returns it.
func (f *fixture) start(m member, query string) trip {
	f.t.Helper()
	rec := f.do(httptest.NewRequest(http.MethodGet, StartPath+query, nil), m.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="signed_request"`) {
		f.t.Fatalf("start: status = %d, body = %q", rec.Code, rec.Body.String())
	}
	c := cookie(rec, pendingCookieName)
	if c == nil {
		f.t.Fatal("start set no pending cookie")
	}
	return trip{pending: c, nonce: f.rp.signed[len(f.rp.signed)-1].Nonce}
}

// signIn makes the RP server report a good sign-in as id@testHome for the
// trip, vouched for by the RP domain, and returns the token that carries it.
// edit bends it.
func (f *fixture) signIn(tr trip, id string, edit func(*login)) string {
	name := "Foo"
	l := &login{
		verified: true,
		assertion: api.IdentityAssertion{
			UserId: id, Domain: testHome, Audience: testRPDomain, Nonce: tr.nonce,
			IssuedAt: f.now, ExpiresAt: f.now.Add(5 * time.Minute), DisplayName: &name, Application: testApp,
		},
		info: api.UserInfo{
			UserId: id, Domain: testHome,
			Claims: []api.Claim{f.rp.humanClaim(id)},
			HumanRefresh: &api.HumanRefreshTicket{
				Grant: api.HumanRefreshGrant{
					Subject: id + "@" + testHome, Application: testApp, Nonce: tr.nonce, ExpiresAt: f.now.Add(24 * time.Hour),
				},
				KeyId: "k1", Signature: []byte("sig"),
			},
		},
	}
	if edit != nil {
		edit(l)
	}
	token := "token-" + tr.nonce
	f.rp.logins[token] = l
	return token
}

// callback is the home domain's cross-site POST: the pending cookie rides
// along, the Lax session cookie does not.
func (f *fixture) callback(tr trip, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/auth/linkkeys/callback",
		strings.NewReader(url.Values{"encrypted_token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://"+testHome)
	return f.do(req, tr.pending)
}

func (f *fixture) finish(m member, tr trip) *httptest.ResponseRecorder {
	return f.do(httptest.NewRequest(http.MethodGet, "/auth/linkkeys/finish", nil), m.cookie, tr.pending)
}

func (f *fixture) confirm(m member, tr trip, origin string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/auth/linkkeys/confirm", nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	return f.do(req, m.cookie, tr.pending)
}

// pass takes m through a whole check as id@testHome, confirming the link if
// asked, and fails the test unless it ends with a redirect onward.
func (f *fixture) pass(m member, id string) {
	f.t.Helper()
	tr := f.start(m, "?account="+url.QueryEscape("foo@"+testHome))
	if rec := f.callback(tr, f.signIn(tr, id, nil)); rec.Code != http.StatusOK {
		f.t.Fatalf("callback: status = %d, body = %q", rec.Code, rec.Body.String())
	}
	rec := f.finish(m, tr)
	if rec.Code == http.StatusOK {
		rec = f.confirm(m, tr, testOrigin)
	}
	if rec.Code != http.StatusSeeOther {
		f.t.Fatalf("finish: status = %d, body = %q", rec.Code, rec.Body.String())
	}
}

func (f *fixture) check(m member) error {
	return f.gate.Check(context.Background(), m.session, m.user.ID)
}

func (f *fixture) wantCheck(m member, want error, what string) {
	f.t.Helper()
	if err := f.check(m); !errors.Is(err, want) {
		f.t.Fatalf("%s: Check = %v, want %v", what, err, want)
	}
}

// ---------------------------------------------------------------------------
// The trip

func TestFirstCheck_LinksAndMakesTheSessionHuman(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	f.wantCheck(alice, ErrCheckNeeded, "before any check")

	tr := f.start(alice, "?account="+url.QueryEscape("Foo@CatalystLinkKeys.com")+
		"&return_to="+url.QueryEscape("https://deuce.forgeutah.tech/x?y=1"))

	// What the RP server was asked to sign.
	req := f.rp.signed[0]
	if req.CallbackUrl != testOrigin+"/auth/linkkeys/callback" {
		t.Errorf("callback URL = %q", req.CallbackUrl)
	}
	if req.RequestedClaims == nil || len(req.RequestedClaims.Required) != 1 || len(req.RequestedClaims.Optional) != 0 {
		t.Fatalf("requested claims = %+v, want one required", req.RequestedClaims)
	}
	rc := req.RequestedClaims.Required[0]
	if rc.ClaimType != "is_human" || rc.Datatype != api.ClaimValueTypeBool || rc.VerifiedBy == nil || *rc.VerifiedBy != api.VerifyingPartyRpDomain {
		t.Errorf("requested claim = %+v, want is_human, bool, verified by the RP domain", rc)
	}
	// The pending cookie must survive a cross-site POST, and nothing else.
	if c := tr.pending; c.SameSite != http.SameSiteNoneMode || !c.Secure || !c.HttpOnly || c.Domain != "" || c.Path != "/" {
		t.Errorf("pending cookie = %+v", c)
	}

	// The callback answers at once with a page that moves on to the
	// finish. It checks nothing and grants nothing.
	rec := f.callback(tr, f.signIn(tr, lkFoo, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `location.replace("/auth/linkkeys/finish")`) {
		t.Fatalf("callback: status = %d, body = %q", rec.Code, rec.Body.String())
	}
	if f.rp.decrypts != 0 {
		t.Errorf("the callback called the RP server")
	}
	f.wantCheck(alice, ErrCheckNeeded, "after the callback, before the finish")

	// First time: the member is asked before anything is linked.
	rec = f.finish(alice, tr)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, lkFoo+"@"+testHome) || !strings.Contains(body, "U_ALICE") {
		t.Fatalf("finish: status = %d, want the confirmation naming both accounts; body = %q", rec.Code, body)
	}
	// Under "no-referrer" a browser sends "Origin: null" with the
	// confirmation's POST, and its Origin check would refuse the member.
	if rp := rec.Header().Get("Referrer-Policy"); rp != "same-origin" {
		t.Errorf("Referrer-Policy = %q on the confirmation page, want same-origin", rp)
	}
	if _, err := f.store.IdentityOf(context.Background(), alice.user.ID); !errors.Is(err, ErrNotLinked) {
		t.Fatalf("linked before confirmation: %v", err)
	}
	f.wantCheck(alice, ErrCheckNeeded, "before confirmation")

	rec = f.confirm(alice, tr, testOrigin)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://deuce.forgeutah.tech/x?y=1" {
		t.Fatalf("confirm: status = %d, location = %q", rec.Code, rec.Header().Get("Location"))
	}
	id, err := f.store.IdentityOf(context.Background(), alice.user.ID)
	if err != nil || id.LKUserID != lkFoo || id.Domain != testHome {
		t.Fatalf("identity = %+v, %v", id, err)
	}
	f.wantCheck(alice, nil, "after the check")
	if f.rp.refreshes != 0 {
		t.Errorf("a fresh decision was refreshed")
	}
}

func TestLinkedMember_GoesStraightThrough_ToTheLinkedDomain(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	f.pass(alice, lkFoo)

	// A new Slack session starts with no decision, whatever the old one holds.
	again := f.newSession(alice.user)
	f.wantCheck(again, ErrCheckNeeded, "new session")

	// No account asked for, and one typed in is ignored: the link decides.
	f.dns["_linkkeys_apis."+testHome] = []string{"v=lk1 tcp=" + testHome + " https=login.catalystlinkkeys.com"}
	rec := f.do(httptest.NewRequest(http.MethodGet, StartPath+"?account=x@evil.example", nil), again.cookie)
	if !strings.Contains(rec.Body.String(), `action="https://login.catalystlinkkeys.com/auth/authorize"`) {
		t.Fatalf("start did not post to the linked domain's published origin; body = %q", rec.Body.String())
	}
	tr := trip{pending: cookie(rec, pendingCookieName), nonce: f.rp.signed[len(f.rp.signed)-1].Nonce}
	f.callback(tr, f.signIn(tr, lkFoo, nil))
	if rec := f.finish(again, tr); rec.Code != http.StatusSeeOther {
		t.Fatalf("finish: status = %d, want straight through", rec.Code)
	}
	f.wantCheck(again, nil, "new session after its check")
}

func TestStart_NeedsASlackSession(t *testing.T) {
	f := newFixture(t)
	rec := f.do(httptest.NewRequest(http.MethodGet, StartPath+"?account=foo@"+testHome+
		"&return_to="+url.QueryEscape("https://deuce.forgeutah.tech/x"), nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/?return_to="+url.QueryEscape("https://deuce.forgeutah.tech/x") {
		t.Fatalf("status = %d, location = %q; want the sign-in page", rec.Code, rec.Header().Get("Location"))
	}
	if len(f.rp.signed) != 0 {
		t.Error("the RP server was called for a signed-out caller")
	}
}

func TestStart_AsksForTheAccount(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	for _, q := range []string{"", "?account=", "?account=foo@localhost", "?account=" + url.QueryEscape("foo@evil.example/x"), "?account=" + url.QueryEscape("foo@evil.example:8443")} {
		rec := f.do(httptest.NewRequest(http.MethodGet, StartPath+q, nil), alice.cookie)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="account"`) {
			t.Errorf("%q: status = %d, want the form", q, rec.Code)
		}
		if cookie(rec, pendingCookieName) != nil {
			t.Errorf("%q: pending cookie set", q)
		}
	}
	if len(f.rp.signed) != 0 {
		t.Error("the RP server was called without a usable account")
	}
}

func TestStart_TamperedReturnTo_FallsBackToDefault(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	tr := f.start(alice, "?account=foo@"+testHome+"&return_to="+url.QueryEscape("https://evil.example/"))
	f.callback(tr, f.signIn(tr, lkFoo, nil))
	f.finish(alice, tr)
	if rec := f.confirm(alice, tr, testOrigin); rec.Header().Get("Location") != "https://auth.forgeutah.tech/" {
		t.Errorf("location = %q", rec.Header().Get("Location"))
	}
}

// Each way a callback can be wrong. None leaves anything to finish, and none
// makes the session human.
func TestCallback_Refusals(t *testing.T) {
	cases := map[string]struct {
		edit       func(f *fixture, l *login)
		wantStatus int
	}{
		"assertion not verified":         {func(f *fixture, l *login) { l.verified = false }, 403},
		"assertion from another domain":  {func(f *fixture, l *login) { l.assertion.Domain = "evil.example" }, 403},
		"another audience":               {func(f *fixture, l *login) { l.assertion.Audience = "other-rp.example" }, 403},
		"another application":            {func(f *fixture, l *login) { l.assertion.Application.ApplicationId = "other-app" }, 403},
		"another application account":    {func(f *fixture, l *login) { l.assertion.Application.SubjectUserId = lkOther }, 403},
		"another login's nonce":          {func(f *fixture, l *login) { l.assertion.Nonce = "someone-elses" }, 403},
		"assertion expired":              {func(f *fixture, l *login) { l.assertion.ExpiresAt = f.now }, 403},
		"no account id":                  {func(f *fixture, l *login) { l.assertion.UserId = "" }, 403},
		"userinfo about another account": {func(f *fixture, l *login) { l.info.UserId = lkOther }, 403},
		"userinfo about another domain":  {func(f *fixture, l *login) { l.info.Domain = "evil.example" }, 403},
		"two is_human claims": {func(f *fixture, l *login) {
			l.info.Claims = append(l.info.Claims, f.rp.humanClaim(lkFoo))
		}, 403},
		"ticket for another application": {func(f *fixture, l *login) { l.info.HumanRefresh.Grant.Application.ApplicationId = "other-app" }, 403},
		"ticket for another account":     {func(f *fixture, l *login) { l.info.HumanRefresh.Grant.Subject = lkOther + "@" + testHome }, 403},
		"ticket from another login":      {func(f *fixture, l *login) { l.info.HumanRefresh.Grant.Nonce = "someone-elses" }, 403},
		"ticket expired":                 {func(f *fixture, l *login) { l.info.HumanRefresh.Grant.ExpiresAt = f.now }, 403},

		// Not vouched for, in each of the ways that can show.
		"rp server says the claim is unverified": {func(f *fixture, l *login) { l.infoErr = rpRefusal(api.RpErrorCodeRequiredClaimUnverified) }, 403},
		"no is_human claim":                      {func(f *fixture, l *login) { l.info.Claims = nil }, 403},
		"no refresh ticket":                      {func(f *fixture, l *login) { l.info.HumanRefresh = nil }, 403},
		"claim says false":                       {func(f *fixture, l *login) { l.info.Claims[0].ClaimValue = []byte("false") }, 403},
		"claim about another account":            {func(f *fixture, l *login) { l.info.Claims[0].UserId = lkOther }, 403},
		"claim without an expiry":                {func(f *fixture, l *login) { l.info.Claims[0].ExpiresAt = nil }, 403},
		"claim expired":                          {func(f *fixture, l *login) { e := f.now; l.info.Claims[0].ExpiresAt = &e }, 403},
		// The home domain calling its own user human is not Forge doing so.
		"claim signed by the home domain only": {func(f *fixture, l *login) { f.rp.signers = []string{testHome} }, 403},
		"claim signed by nobody":               {func(f *fixture, l *login) { f.rp.signers = nil }, 403},

		// The RP server failing is not a no, and not a yes.
		"userinfo upstream failure": {func(f *fixture, l *login) { l.infoErr = rpRefusal(api.RpErrorCodeUpstreamFailed) }, 502},
		"verify-claims unreachable": {func(f *fixture, l *login) { f.rp.verifyErr = errors.New("connection refused") }, 502},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			alice := f.member("U_ALICE")
			tr := f.start(alice, "?account=foo@"+testHome)
			token := f.signIn(tr, lkFoo, func(l *login) { tc.edit(f, l) })

			f.callback(tr, token)
			if rec := f.finish(alice, tr); rec.Code != tc.wantStatus {
				t.Errorf("finish status = %d, want %d", rec.Code, tc.wantStatus)
			}
			// A round-trip that failed is over: there is no second try at it.
			if rec := f.finish(alice, tr); rec.Code != http.StatusBadRequest {
				t.Errorf("finish again after a refusal: status = %d, want 400", rec.Code)
			}
			if rec := f.confirm(alice, tr, testOrigin); rec.Code != http.StatusBadRequest {
				t.Errorf("confirm after a refused callback: status = %d, want 400", rec.Code)
			}
			if _, err := f.store.IdentityOf(context.Background(), alice.user.ID); !errors.Is(err, ErrNotLinked) {
				t.Errorf("an account was linked: %v", err)
			}
			f.wantCheck(alice, ErrCheckNeeded, "after a refused callback")
		})
	}
}

func TestCallback_WithoutItsPendingState(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	tr := f.start(alice, "?account=foo@"+testHome)
	token := f.signIn(tr, lkFoo, nil)

	// No cookie; a cookie naming nothing; a token the RP cannot decrypt.
	if rec := f.callback(trip{}, token); rec.Code != http.StatusBadRequest {
		t.Errorf("no pending cookie: status = %d", rec.Code)
	}
	if rec := f.callback(trip{pending: &http.Cookie{Name: pendingCookieName, Value: "made-up"}}, token); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown handle: status = %d", rec.Code)
	}
	// Those did not use up the real one.
	if rec := f.callback(tr, token); rec.Code != http.StatusOK {
		t.Fatalf("the real callback: status = %d", rec.Code)
	}
	// A token is received once: a second POST gets nothing, whatever it
	// brings, and does not replace the first.
	other := f.signIn(trip{nonce: tr.nonce + "x"}, lkOther, nil)
	for _, again := range []string{token, other} {
		if rec := f.callback(tr, again); rec.Code != http.StatusBadRequest {
			t.Errorf("second callback: status = %d, want 400", rec.Code)
		}
	}
	if rec := f.finish(alice, tr); rec.Code != http.StatusOK {
		t.Errorf("finish after a replay attempt: status = %d", rec.Code)
	}
}

func TestCallback_AfterThePendingStateRanOut(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	tr := f.start(alice, "?account=foo@"+testHome)
	token := f.signIn(tr, lkFoo, func(l *login) { l.assertion.ExpiresAt = f.now.Add(time.Hour) })
	f.now = f.now.Add(pendingLifetime + time.Second)
	if rec := f.callback(tr, token); rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

// A verified check belongs to the session that started it.
func TestFinish_OnlyForTheSessionThatStarted(t *testing.T) {
	f := newFixture(t)
	alice, bob := f.member("U_ALICE"), f.member("U_BOB")
	tr := f.start(alice, "?account=foo@"+testHome)
	f.callback(tr, f.signIn(tr, lkFoo, nil))

	for name, m := range map[string]member{"signed out": {}, "another member": bob, "the member's other session": f.newSession(alice.user)} {
		want := http.StatusBadRequest
		if m.cookie == nil {
			want = http.StatusUnauthorized
		}
		if rec := f.finish(m, tr); rec.Code != want {
			t.Errorf("finish, %s: status = %d, want %d", name, rec.Code, want)
		}
		if rec := f.confirm(m, tr, testOrigin); rec.Code != want {
			t.Errorf("confirm, %s: status = %d, want %d", name, rec.Code, want)
		}
	}
	if _, err := f.store.IdentityOf(context.Background(), bob.user.ID); !errors.Is(err, ErrNotLinked) {
		t.Errorf("bob got alice's check: %v", err)
	}
	// None of those spent a call to the RP server, and none used up the
	// check: its own session can still finish it.
	if f.rp.decrypts != 0 {
		t.Errorf("RP calls made for callers with no right to the check: %d", f.rp.decrypts)
	}
	if rec := f.finish(alice, tr); rec.Code != http.StatusOK {
		t.Fatalf("the starting session, afterwards: status = %d, want the confirmation", rec.Code)
	}
	// Signing out ends the check with the session.
	if err := f.sessions.Delete(context.Background(), alice.session); err != nil {
		t.Fatal(err)
	}
	if rec := f.confirm(alice, tr, testOrigin); rec.Code != http.StatusUnauthorized {
		t.Errorf("confirm after sign-out: status = %d, want 401", rec.Code)
	}
}

func TestConfirm_SameOriginOnly(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	tr := f.start(alice, "?account=foo@"+testHome)
	f.callback(tr, f.signIn(tr, lkFoo, nil))
	f.finish(alice, tr)

	for name, origin := range map[string]string{"missing": "", "another site": "https://evil.example", "the home domain": "https://" + testHome} {
		if rec := f.confirm(alice, tr, origin); rec.Code != http.StatusForbidden {
			t.Errorf("origin %s: status = %d, want 403", name, rec.Code)
		}
	}
	if _, err := f.store.IdentityOf(context.Background(), alice.user.ID); !errors.Is(err, ErrNotLinked) {
		t.Fatalf("linked by a cross-origin confirm: %v", err)
	}
	if rec := f.confirm(alice, tr, testOrigin); rec.Code != http.StatusSeeOther {
		t.Errorf("same-origin confirm: status = %d", rec.Code)
	}
}

// The link is permanent: a member cannot pass as another LinkKeys account,
// and an account cannot serve two members.
func TestConflictingLinksAreRefused(t *testing.T) {
	f := newFixture(t)
	alice, bob := f.member("U_ALICE"), f.member("U_BOB")
	f.pass(alice, lkFoo)

	// Alice, linked to Foo, comes back as a different vouched-for account.
	again := f.newSession(alice.user)
	tr := f.start(again, "")
	f.callback(tr, f.signIn(tr, lkOther, nil))
	if rec := f.finish(again, tr); rec.Code != http.StatusForbidden {
		t.Errorf("another account for a linked member: status = %d, want 403", rec.Code)
	}
	f.wantCheck(again, ErrCheckNeeded, "after signing in as another account")

	// Bob comes back as Foo, which is Alice's.
	tr = f.start(bob, "?account=foo@"+testHome)
	f.callback(tr, f.signIn(tr, lkFoo, nil))
	if rec := f.finish(bob, tr); rec.Code != http.StatusForbidden {
		t.Errorf("an account already linked elsewhere: status = %d, want 403", rec.Code)
	}
	if rec := f.confirm(bob, tr, testOrigin); rec.Code != http.StatusBadRequest {
		t.Errorf("confirm after the refusal: status = %d, want 400", rec.Code)
	}
	f.wantCheck(bob, ErrCheckNeeded, "bob")
	if id, _ := f.store.IdentityOf(context.Background(), alice.user.ID); id == nil || id.LKUserID != lkFoo {
		t.Errorf("alice's link changed: %+v", id)
	}
}

func TestStoreLink_Conflicts(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	alice, bob := f.member("U_ALICE"), f.member("U_BOB")
	if err := f.store.Link(ctx, alice.user.ID, lkFoo, testHome); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Link(ctx, alice.user.ID, lkFoo, testHome); err != nil {
		t.Errorf("the same link again: %v", err)
	}
	if err := f.store.Link(ctx, alice.user.ID, lkOther, testHome); !errors.Is(err, ErrLinkConflict) {
		t.Errorf("a second account for one member: %v", err)
	}
	if err := f.store.Link(ctx, bob.user.ID, lkFoo, testHome); !errors.Is(err, ErrLinkConflict) {
		t.Errorf("one account for a second member: %v", err)
	}
	// The same id at another domain is another account.
	if err := f.store.Link(ctx, bob.user.ID, lkFoo, "other.example"); err != nil {
		t.Errorf("same id, another domain: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Sign-in with LinkKeys alone

// login starts a sign-in from the sign-in page's form.
func (f *fixture) login(account, returnTo, origin string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, LoginPath,
		strings.NewReader(url.Values{"account": {account}, "return_to": {returnTo}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	return f.do(req, cookies...)
}

func (f *fixture) startLogin(account, returnTo string) trip {
	f.t.Helper()
	rec := f.login(account, returnTo, testOrigin)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="signed_request"`) {
		f.t.Fatalf("login: status = %d, body = %q", rec.Code, rec.Body.String())
	}
	return trip{pending: cookie(rec, pendingCookieName), nonce: f.rp.signed[len(f.rp.signed)-1].Nonce}
}

// emailClaims are the two claims of an address the home domain verified.
func emailClaims(id, addr string) []api.Claim {
	return []api.Claim{
		{ClaimId: "email-" + id, UserId: id, ClaimType: "email", ClaimValue: []byte(addr)},
		{ClaimId: "emailv-" + id, UserId: id, ClaimType: "email_verified", ClaimValue: []byte("true")},
	}
}

// signedInAs returns the member a finished sign-in's session cookie is for.
func (f *fixture) signedInAs(rec *httptest.ResponseRecorder) member {
	f.t.Helper()
	c := cookie(rec, session.CookieName)
	if c == nil {
		f.t.Fatalf("no session cookie; status = %d, body = %q", rec.Code, rec.Body.String())
	}
	sess, err := f.sessions.Get(context.Background(), c.Value)
	if err != nil {
		f.t.Fatalf("session: %v", err)
	}
	u, err := f.users.Get(context.Background(), sess.UserID)
	if err != nil {
		f.t.Fatalf("user: %v", err)
	}
	return member{user: u, session: sess.ID, cookie: c}
}

func TestLogin_NewPerson_BecomesAMember(t *testing.T) {
	f := newFixture(t)
	// The home domain signs the email claims; the RP domain signs is_human.
	f.rp.signers = []string{testRPDomain, testHome}

	tr := f.startLogin("Foo@"+testHome, "https://deuce.forgeutah.tech/x")
	req := f.rp.signed[0]
	if len(req.RequestedClaims.Required) != 1 || req.RequestedClaims.Required[0].ClaimType != "is_human" ||
		*req.RequestedClaims.Required[0].VerifiedBy != api.VerifyingPartyRpDomain {
		t.Errorf("required claims = %+v, want is_human by the RP domain", req.RequestedClaims.Required)
	}
	if len(req.RequestedClaims.Optional) != 2 || *req.RequestedClaims.Optional[0].VerifiedBy != api.VerifyingPartyHomeDomain {
		t.Errorf("optional claims = %+v, want the email pair by the home domain", req.RequestedClaims.Optional)
	}

	token := f.signIn(tr, lkFoo, func(l *login) {
		l.info.Claims = append(l.info.Claims, emailClaims(lkFoo, "Foo@Example.org")...)
	})
	if rec := f.callback(tr, token); rec.Code != http.StatusOK {
		t.Fatalf("callback: status = %d, body = %q", rec.Code, rec.Body.String())
	}
	// The finish needs no session: making one is its job.
	rec := f.finish(member{}, tr)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://deuce.forgeutah.tech/x" {
		t.Fatalf("finish: status = %d, location = %q", rec.Code, rec.Header().Get("Location"))
	}
	m := f.signedInAs(rec)
	u := m.user
	if u.LinkKeysAccount != lkFoo+"@"+testHome || u.SlackUserID != "" || u.SlackTeamID != "" {
		t.Errorf("user = %+v, want a LinkKeys-only member", u)
	}
	if u.Name != "Foo" || u.Email != "foo@example.org" || len(u.Roles) != 0 {
		t.Errorf("profile = %q, %q, roles %v", u.Name, u.Email, u.Roles)
	}
	// The sign-in earned a human decision; the new session holds it.
	f.wantCheck(m, nil, "the new session")
	if id, err := f.store.IdentityOf(context.Background(), u.ID); err != nil || id.LKUserID != lkFoo {
		t.Errorf("identity = %+v, %v", id, err)
	}

	// The same token and cookie again sign nobody in.
	if rec := f.finish(member{}, tr); cookie(rec, session.CookieName) != nil {
		t.Error("a finished sign-in was finished twice")
	}

	// Signing in again is the same member, not a second one.
	tr = f.startLogin("foo@"+testHome, "")
	f.callback(tr, f.signIn(tr, lkFoo, nil))
	again := f.signedInAs(f.finish(member{}, tr))
	if again.user.ID != u.ID {
		t.Errorf("second sign-in made member %d, want %d again", again.user.ID, u.ID)
	}
	// With no verified address this time, the stale one is dropped.
	if again.user.Email != "" {
		t.Errorf("email = %q, want none", again.user.Email)
	}
}

// Being vouched for by the RP domain is what admits a person. Nothing else
// about a LinkKeys account does.
func TestLogin_NotVouchedFor_NoSession(t *testing.T) {
	for name, edit := range map[string]func(f *fixture, l *login){
		"no is_human claim":             func(f *fixture, l *login) { l.info.Claims = nil },
		"rp says unverified":            func(f *fixture, l *login) { l.infoErr = rpRefusal(api.RpErrorCodeRequiredClaimUnverified) },
		"human by the home domain only": func(f *fixture, l *login) { f.rp.signers = []string{testHome} },
		"assertion not verified":        func(f *fixture, l *login) { l.verified = false },
		"another login's nonce":         func(f *fixture, l *login) { l.assertion.Nonce = "someone-elses" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			tr := f.startLogin("foo@"+testHome, "")
			f.callback(tr, f.signIn(tr, lkFoo, func(l *login) { edit(f, l) }))
			rec := f.finish(member{}, tr)
			if rec.Code != http.StatusForbidden {
				t.Errorf("finish status = %d, want 403", rec.Code)
			}
			if cookie(rec, session.CookieName) != nil {
				t.Error("a session was made")
			}
			var n int
			if err := f.db.Reader.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil || n != 0 {
				t.Errorf("users = %d, %v; want none", n, err)
			}
		})
	}
}

// A Slack member who linked a LinkKeys account can sign in with it, and is
// the same member with the same roles: no second account appears.
func TestLogin_LinkedSlackMember_IsThatMember(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	if err := f.users.SetRoles(context.Background(), alice.user.ID, []string{"ai-dev"}); err != nil {
		t.Fatal(err)
	}
	f.pass(alice, lkFoo)

	f.rp.signers = []string{testRPDomain, testHome}
	tr := f.startLogin("foo@"+testHome, "")
	f.callback(tr, f.signIn(tr, lkFoo, func(l *login) {
		l.info.Claims = append(l.info.Claims, emailClaims(lkFoo, "other@example.org")...)
	}))
	m := f.signedInAs(f.finish(member{}, tr))
	if m.user.ID != alice.user.ID || m.user.SlackUserID != "U_ALICE" || m.user.LinkKeysAccount != "" {
		t.Fatalf("signed in as %+v, want alice", m.user)
	}
	// Her profile and roles are Slack's and the admin's, not LinkKeys'.
	if m.user.Email != alice.user.Email || m.user.Name != "U_ALICE" || len(m.user.Roles) != 1 {
		t.Errorf("profile changed: %q, %q, %v", m.user.Email, m.user.Name, m.user.Roles)
	}
	if m.session == alice.session {
		t.Error("the sign-in reused her old session")
	}
	f.wantCheck(m, nil, "the new session")
}

// An address is taken only when the home domain verified it, and only when
// no other member already has it.
func TestLogin_Email(t *testing.T) {
	cases := map[string]struct {
		claims  func() []api.Claim
		signers []string
		want    string
	}{
		"verified by the home domain":   {func() []api.Claim { return emailClaims(lkFoo, "foo@example.org") }, []string{testRPDomain, testHome}, "foo@example.org"},
		"not signed by the home domain": {func() []api.Claim { return emailClaims(lkFoo, "foo@example.org") }, []string{testRPDomain}, ""},
		"no email_verified claim":       {func() []api.Claim { return emailClaims(lkFoo, "foo@example.org")[:1] }, []string{testRPDomain, testHome}, ""},
		"email_verified is false": {func() []api.Claim {
			c := emailClaims(lkFoo, "foo@example.org")
			c[1].ClaimValue = []byte("false")
			return c
		}, []string{testRPDomain, testHome}, ""},
		"claims about another account": {func() []api.Claim { return emailClaims(lkOther, "foo@example.org") }, []string{testRPDomain, testHome}, ""},
		"not an address":               {func() []api.Claim { return emailClaims(lkFoo, "foo") }, []string{testRPDomain, testHome}, ""},
		"header injection":             {func() []api.Claim { return emailClaims(lkFoo, "a@b.c\r\nX-Forge-Roles: admin") }, []string{testRPDomain, testHome}, ""},
		// Alice is a Slack member with this address. A LinkKeys account
		// claiming it does not get to answer to it too.
		"another member's address": {func() []api.Claim { return emailClaims(lkFoo, "U_ALICE@example.com") }, []string{testRPDomain, testHome}, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.member("U_ALICE") // u_alice@example.com
			f.rp.signers = tc.signers
			tr := f.startLogin("foo@"+testHome, "")
			f.callback(tr, f.signIn(tr, lkFoo, func(l *login) { l.info.Claims = append(l.info.Claims, tc.claims()...) }))
			m := f.signedInAs(f.finish(member{}, tr))
			if m.user.Email != tc.want {
				t.Errorf("email = %q, want %q", m.user.Email, tc.want)
			}
		})
	}
}

func TestLogin_StartIsSameOriginOnly(t *testing.T) {
	f := newFixture(t)
	for name, origin := range map[string]string{"missing": "", "another site": "https://evil.example"} {
		if rec := f.login("foo@"+testHome, "", origin); rec.Code != http.StatusForbidden {
			t.Errorf("origin %s: status = %d, want 403", name, rec.Code)
		}
	}
	if len(f.rp.signed) != 0 {
		t.Error("a cross-origin sign-in reached the RP server")
	}
}

func TestLogin_BadAccount_BackToTheSignInPage(t *testing.T) {
	f := newFixture(t)
	for _, account := range []string{"", "foo", "foo@localhost", "foo@evil.example/x"} {
		rec := f.login(account, "https://deuce.forgeutah.tech/x", testOrigin)
		want := "/?error=linkkeys_account&return_to=" + url.QueryEscape("https://deuce.forgeutah.tech/x")
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
			t.Errorf("%q: status = %d, location = %q", account, rec.Code, rec.Header().Get("Location"))
		}
	}
}

// A sign-in's result goes to the browser that started it, and a human
// check's result is never turned into a sign-in.
func TestLogin_AndCheck_DoNotCross(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")

	// A check, verified, presented without its session: no sign-in.
	tr := f.start(alice, "?account=foo@"+testHome)
	f.callback(tr, f.signIn(tr, lkFoo, nil))
	if rec := f.finish(member{}, tr); rec.Code != http.StatusUnauthorized || cookie(rec, session.CookieName) != nil {
		t.Errorf("a check finished as a sign-in: status = %d", rec.Code)
	}

	// A sign-in, verified, cannot be confirmed as a link by a member.
	tr = f.startLogin("bar@"+testHome, "")
	f.callback(tr, f.signIn(tr, lkOther, nil))
	if rec := f.confirm(alice, tr, testOrigin); rec.Code != http.StatusBadRequest {
		t.Errorf("a sign-in confirmed as a link: status = %d", rec.Code)
	}
	if _, err := f.store.IdentityOf(context.Background(), alice.user.ID); !errors.Is(err, ErrNotLinked) {
		t.Errorf("alice got linked: %v", err)
	}
	// Without the cookie there is nothing to finish.
	if rec := f.finish(member{}, trip{}); cookie(rec, session.CookieName) != nil {
		t.Error("a sign-in finished without its cookie")
	}
}

// Off unless asked for: the human check alone opens no new way in.
func TestLogin_OffByDefault(t *testing.T) {
	f := newFixtureWith(t, false)
	if rec := f.login("foo@"+testHome, "", testOrigin); rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("login with sign-in off: status = %d", rec.Code)
	}
	if len(f.rp.signed) != 0 {
		t.Error("the RP server was called")
	}
	// Even a sign-in row that somehow exists is not honoured.
	if err := f.store.start(context.Background(), pending{
		Handle: "h", Login: true, Nonce: "n", HomeDomain: testHome, APIBase: "https://" + testHome,
		ReturnTo: "https://auth.forgeutah.tech/", ExpiresAt: f.now.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	tr := trip{pending: &http.Cookie{Name: pendingCookieName, Value: "h"}, nonce: "n"}
	f.callback(tr, f.signIn(tr, lkFoo, nil))
	if rec := f.finish(member{}, tr); cookie(rec, session.CookieName) != nil {
		t.Error("a sign-in finished with sign-in off")
	}
}

// ---------------------------------------------------------------------------
// The gate

func TestGate_RefreshesAnExpiredDecision(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	f.pass(alice, lkFoo)

	var got api.HumanRefreshTicket
	f.rp.refresh = func(tk api.HumanRefreshTicket) (api.Claim, error) {
		got = tk
		return f.rp.humanClaim(lkFoo), nil
	}

	// Inside the decision's five minutes: no call.
	f.now = f.now.Add(4*time.Minute + 59*time.Second)
	f.wantCheck(alice, nil, "inside the decision")
	if f.rp.refreshes != 0 {
		t.Fatalf("refreshed a live decision")
	}

	// At its expiry: one call, with the ticket from the check.
	f.now = f.now.Add(time.Second)
	f.wantCheck(alice, nil, "at expiry, with a good refresh")
	if f.rp.refreshes != 1 {
		t.Fatalf("refreshes = %d, want 1", f.rp.refreshes)
	}
	if got.Grant.Subject != lkFoo+"@"+testHome || got.Grant.Application != testApp || got.KeyId != "k1" || string(got.Signature) != "sig" {
		t.Errorf("refreshed with %+v, want the stored ticket", got)
	}
	// And the new decision is used until it, too, runs out.
	f.now = f.now.Add(4 * time.Minute)
	f.wantCheck(alice, nil, "inside the renewed decision")
	if f.rp.refreshes != 1 {
		t.Errorf("refreshes = %d, want still 1", f.rp.refreshes)
	}
}

// A decision is used for five minutes at most, whatever expiry it carries.
func TestGate_CapsADecisionAtFiveMinutes(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	tr := f.start(alice, "?account=foo@"+testHome)
	f.callback(tr, f.signIn(tr, lkFoo, func(l *login) {
		far := f.now.Add(12 * time.Hour)
		l.info.Claims[0].ExpiresAt = &far
	}))
	f.finish(alice, tr)
	f.confirm(alice, tr, testOrigin)

	f.rp.refresh = func(api.HumanRefreshTicket) (api.Claim, error) {
		c := f.rp.humanClaim(lkFoo)
		far := f.now.Add(12 * time.Hour)
		c.ExpiresAt = &far
		return c, nil
	}
	f.now = f.now.Add(5 * time.Minute)
	f.wantCheck(alice, nil, "after five minutes")
	if f.rp.refreshes != 1 {
		t.Fatalf("refreshes = %d, want 1: a 12-hour claim was trusted past five minutes", f.rp.refreshes)
	}
	f.now = f.now.Add(5 * time.Minute)
	f.wantCheck(alice, nil, "five minutes after the refresh")
	if f.rp.refreshes != 2 {
		t.Errorf("refreshes = %d, want 2", f.rp.refreshes)
	}
}

// An exclusion on the RP domain takes effect at the next refresh, and
// lifting it restores access without another trip.
func TestGate_RefusalDenies_UntilItIsLifted(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	f.pass(alice, lkFoo)

	f.now = f.now.Add(6 * time.Minute)
	f.rp.refresh = nil // refuses
	f.wantCheck(alice, ErrNotHuman, "excluded")
	f.wantCheck(alice, ErrNotHuman, "still excluded")

	f.rp.refresh = func(api.HumanRefreshTicket) (api.Claim, error) { return f.rp.humanClaim(lkFoo), nil }
	f.wantCheck(alice, nil, "reinstated")
}

func TestGate_RefreshedClaimMustHold(t *testing.T) {
	bad := map[string]func(f *fixture, c *api.Claim){
		"says false":                     func(f *fixture, c *api.Claim) { c.ClaimValue = []byte("false") },
		"about another account":          func(f *fixture, c *api.Claim) { c.UserId = lkOther },
		"another claim type":             func(f *fixture, c *api.Claim) { c.ClaimType = "age_over_21" },
		"no expiry":                      func(f *fixture, c *api.Claim) { c.ExpiresAt = nil },
		"already expired":                func(f *fixture, c *api.Claim) { e := f.now; c.ExpiresAt = &e },
		"signed by the home domain only": func(f *fixture, c *api.Claim) { f.rp.signers = []string{testHome} },
	}
	for name, edit := range bad {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			alice := f.member("U_ALICE")
			f.pass(alice, lkFoo)
			f.now = f.now.Add(6 * time.Minute)
			f.rp.refresh = func(api.HumanRefreshTicket) (api.Claim, error) {
				c := f.rp.humanClaim(lkFoo)
				edit(f, &c)
				return c, nil
			}
			f.wantCheck(alice, ErrNotHuman, name)
		})
	}
}

// When the RP server cannot be asked, the answer is unknown: 503, and the
// decision that ran out is not stretched to cover the gap.
func TestGate_RPServerDown_NeverReusesAnExpiredDecision(t *testing.T) {
	down := map[string]func(f *fixture){
		"refresh-human unreachable": func(f *fixture) {
			f.rp.refresh = func(api.HumanRefreshTicket) (api.Claim, error) { return api.Claim{}, errors.New("connection refused") }
		},
		"refresh-human internal error": func(f *fixture) {
			f.rp.refresh = func(api.HumanRefreshTicket) (api.Claim, error) {
				return api.Claim{}, rpRefusal(api.RpErrorCodeInternal)
			}
		},
		"verify-claims unreachable": func(f *fixture) {
			f.rp.refresh = func(api.HumanRefreshTicket) (api.Claim, error) { return f.rp.humanClaim(lkFoo), nil }
			f.rp.verifyErr = errors.New("connection refused")
		},
	}
	for name, breakIt := range down {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			alice := f.member("U_ALICE")
			f.pass(alice, lkFoo)
			f.now = f.now.Add(5 * time.Minute)
			breakIt(f)
			f.wantCheck(alice, ErrUnavailable, "down")
			f.wantCheck(alice, ErrUnavailable, "still down")

			// Back up: the ticket still renews.
			f.rp.verifyErr = nil
			f.rp.refresh = func(api.HumanRefreshTicket) (api.Claim, error) { return f.rp.humanClaim(lkFoo), nil }
			f.wantCheck(alice, nil, "back up")
		})
	}
}

// A ticket lasts a day. After that only a new check will do, even though
// the Slack session behind it runs for weeks.
func TestGate_TicketExpiry_NeedsANewCheck(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	f.pass(alice, lkFoo)
	f.rp.refresh = func(api.HumanRefreshTicket) (api.Claim, error) { return f.rp.humanClaim(lkFoo), nil }

	// Two minutes before the ticket ends, a refresh gives a decision that
	// would run three minutes past it. It is cut to the ticket's end.
	f.now = f.now.Add(24*time.Hour - 2*time.Minute)
	f.wantCheck(alice, nil, "last refresh")
	f.now = f.now.Add(2 * time.Minute)
	before := f.rp.refreshes
	f.wantCheck(alice, ErrCheckNeeded, "at the ticket's end")
	if f.rp.refreshes != before {
		t.Errorf("an expired ticket was sent to the RP server")
	}
	if _, err := f.sessions.Get(context.Background(), alice.session); err != nil {
		t.Fatalf("the Slack session should still be live: %v", err)
	}
	// The ticket is discarded, not kept around.
	var n int
	if err := f.db.Reader.QueryRow(`SELECT COUNT(*) FROM linkkeys_human`).Scan(&n); err != nil || n != 0 {
		t.Errorf("stored decisions = %d, %v; want 0", n, err)
	}
}

func TestGate_SignOutDiscardsTheTicket(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	f.pass(alice, lkFoo)
	if err := f.sessions.Delete(context.Background(), alice.session); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.db.Reader.QueryRow(`SELECT COUNT(*) FROM linkkeys_human`).Scan(&n); err != nil || n != 0 {
		t.Errorf("stored decisions after sign-out = %d, %v; want 0", n, err)
	}
	f.wantCheck(alice, ErrCheckNeeded, "after sign-out")
}

// A decision counts only for the member whose session it is, and only for
// the account that member has linked.
func TestGate_DecisionIsBoundToMemberAndLink(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	alice, bob := f.member("U_ALICE"), f.member("U_BOB")
	f.pass(alice, lkFoo)

	if err := f.gate.Check(ctx, alice.session, bob.user.ID); !errors.Is(err, ErrCheckNeeded) {
		t.Errorf("alice's session for bob: %v", err)
	}
	if err := f.gate.Check(ctx, bob.session, alice.user.ID); !errors.Is(err, ErrCheckNeeded) {
		t.Errorf("bob's session for alice: %v", err)
	}

	// An operator unlinks alice: her live decision ends with the link, and
	// she can link again.
	if err := f.store.Unlink(ctx, alice.user.ID); err != nil {
		t.Fatal(err)
	}
	f.wantCheck(alice, ErrCheckNeeded, "after unlink")
	if err := f.store.Unlink(ctx, alice.user.ID); !errors.Is(err, ErrNotLinked) {
		t.Errorf("second unlink: %v", err)
	}
	f.pass(alice, lkOther)
	f.wantCheck(alice, nil, "relinked")
}

// A ticket this application cannot use is not sent anywhere.
func TestGate_TicketOfAnotherApplication_NeedsANewCheck(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	f.pass(alice, lkFoo)
	f.gate.lk = &config.LinkKeys{RPDomain: testRPDomain, AppAccountID: testAppAcct, AppID: "renamed-app"}
	f.now = f.now.Add(6 * time.Minute)
	f.wantCheck(alice, ErrCheckNeeded, "after the application changed")
	if f.rp.refreshes != 0 {
		t.Errorf("another application's ticket was sent to the RP server")
	}
}

// ---------------------------------------------------------------------------

// The two pages a member passes through move on by themselves, may do
// nothing else, and are not the bare form the SDK renders.
func TestTransitPages(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	f.dns["_linkkeys_apis."+testHome] = []string{"v=lk1 https=login.catalystlinkkeys.com"}

	out := f.do(httptest.NewRequest(http.MethodGet, StartPath+"?account=foo@"+testHome, nil), alice.cookie)
	body, csp := out.Body.String(), out.Header().Get("Content-Security-Policy")
	for _, want := range []string{
		`action="https://login.catalystlinkkeys.com/auth/authorize"`,
		`name="signed_request" value="signed:`,
		`name="username" value="foo"`,
		`document.getElementById("go").submit()`,
		"Taking you to login.catalystlinkkeys.com",
		`<button type="submit">`, // for a browser that does not submit by itself
	} {
		if !strings.Contains(body, want) {
			t.Errorf("outbound page lacks %q", want)
		}
	}
	// It may post to the home domain and nowhere else, and run its one
	// script and no other.
	if !strings.Contains(csp, "form-action https://login.catalystlinkkeys.com") || !strings.Contains(csp, "script-src 'nonce-") ||
		strings.Contains(csp, "unsafe-inline'; script") || !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("outbound CSP = %q", csp)
	}
	if out.Header().Get("Cache-Control") != "no-store" {
		t.Error("outbound page is cacheable")
	}

	tr := trip{pending: cookie(out, pendingCookieName), nonce: f.rp.signed[0].Nonce}
	back := f.callback(tr, f.signIn(tr, lkFoo, nil))
	body, csp = back.Body.String(), back.Header().Get("Content-Security-Policy")
	for _, want := range []string{
		`content="0;url=/auth/linkkeys/finish"`,
		`href="/auth/linkkeys/finish"`,
		"Signing you in",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("inbound page lacks %q", want)
		}
	}
	if !strings.Contains(csp, "form-action 'none'") || !strings.Contains(csp, "script-src 'nonce-") {
		t.Errorf("inbound CSP = %q", csp)
	}
	// The token is nowhere on the page the browser is handed.
	if strings.Contains(body, "token-") {
		t.Error("the inbound page carries the token")
	}
}

// A reload of the finish while it is still checking, or after, does not
// check twice.
func TestFinish_VerifiesOnce(t *testing.T) {
	f := newFixture(t)
	alice := f.member("U_ALICE")
	tr := f.start(alice, "?account=foo@"+testHome)
	f.callback(tr, f.signIn(tr, lkFoo, nil))
	for range 3 {
		if rec := f.finish(alice, tr); rec.Code != http.StatusOK {
			t.Fatalf("finish: status = %d, want the confirmation each time", rec.Code)
		}
	}
	if f.rp.decrypts != 1 {
		t.Errorf("verifications = %d, want 1", f.rp.decrypts)
	}
	// Once checked, the token is not kept.
	var tokens int
	if err := f.db.Reader.QueryRow(`SELECT COUNT(*) FROM linkkeys_pending WHERE token IS NOT NULL`).Scan(&tokens); err != nil || tokens != 0 {
		t.Errorf("tokens still stored = %d, %v", tokens, err)
	}
}

func TestHomeOrigin(t *testing.T) {
	cases := map[string]struct {
		txt  []string
		want string
	}{
		"no record":             {nil, "https://home.example"},
		"https field":           {[]string{"v=lk1 tcp=home.example https=login.home.example"}, "https://login.home.example"},
		"with port and path":    {[]string{"v=lk1 https=login.home.example:8443/lk/"}, "https://login.home.example:8443/lk"},
		"tcp only":              {[]string{"v=lk1 tcp=home.example"}, "https://home.example"},
		"another version":       {[]string{"v=lk2 https=login.home.example"}, "https://home.example"},
		"not a linkkeys record": {[]string{"google-site-verification=abc", "v=lk1 https=login.home.example"}, "https://login.home.example"},
		"credentials":           {[]string{"v=lk1 https=user:pw@evil.example"}, "https://home.example"},
		"query":                 {[]string{"v=lk1 https=evil.example/?x=1"}, "https://home.example"},
		"fragment":              {[]string{"v=lk1 https=evil.example/#x"}, "https://home.example"},
	}
	for name, tc := range cases {
		dns := fakeDNS{}
		if tc.txt != nil {
			dns["_linkkeys_apis.home.example"] = tc.txt
		}
		if got := homeOrigin(context.Background(), dns, "home.example"); got != tc.want {
			t.Errorf("%s: origin = %q, want %q", name, got, tc.want)
		}
	}
}

func TestCleanName(t *testing.T) {
	for in, want := range map[string]string{
		"Foo Bar":                     "Foo Bar",
		"  Zoë  ":                     "Zoë",
		"Foo\r\nX-Forge-Roles: admin": "FooX-Forge-Roles: admin",
		"\x00\x1f":                    "",
		strings.Repeat("é", 200):      strings.Repeat("é", 120),
	} {
		if got := cleanName(in); got != want {
			t.Errorf("cleanName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseAccount(t *testing.T) {
	for raw, want := range map[string][2]string{
		"foo@Example.com":      {"foo", "example.com"},
		" example.com ":        {"", "example.com"},
		"a@b@example.com":      {"a@b", "example.com"},
		"foo":                  {"", ""},
		"foo@":                 {"", ""},
		"foo@example.com/x":    {"", ""},
		"foo@example.com:8443": {"", ""},
		"foo@127.0.0.1":        {"", ""},
		"https://example.com":  {"", ""},
	} {
		if u, d := parseAccount(raw); u != want[0] || d != want[1] {
			t.Errorf("parseAccount(%q) = %q, %q; want %q, %q", raw, u, d, want[0], want[1])
		}
	}
}

// The account of a sign-in that worked is remembered for the sign-in page's
// box, as it was typed. One that did not work is not.
func TestLogin_RemembersTheAccountThatWorked(t *testing.T) {
	f := newFixture(t)
	remembered := func(cookies ...*http.Cookie) string {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, c := range cookies {
			if c != nil {
				req.AddCookie(c)
			}
		}
		return RememberedAccount(req)
	}

	// Typed with capitals in the domain and space around it; kept tidy.
	rec := f.login("  Foo@"+strings.ToUpper(testHome)+" ", "", testOrigin)
	trying := cookie(rec, tryingCookieName)
	if trying == nil || !trying.HttpOnly || !trying.Secure || trying.SameSite != http.SameSiteLaxMode || trying.Path != "/" || trying.Domain != "" {
		t.Fatalf("trying cookie = %+v, want one only this host gets and no script reads", trying)
	}
	if trying.MaxAge != int(pendingLifetime/time.Second) {
		t.Errorf("trying cookie lives %ds, want as long as the round-trip may take", trying.MaxAge)
	}
	// Starting remembers nothing yet.
	if cookie(rec, rememberCookieName) != nil || remembered(trying) != "" {
		t.Fatal("an account was remembered before its sign-in worked")
	}

	tr := trip{pending: cookie(rec, pendingCookieName), nonce: f.rp.signed[len(f.rp.signed)-1].Nonce}
	f.callback(tr, f.signIn(tr, lkFoo, nil))
	done := f.do(httptest.NewRequest(http.MethodGet, "/auth/linkkeys/finish", nil), tr.pending, trying)
	if cookie(done, session.CookieName) == nil {
		t.Fatalf("the sign-in did not finish: status = %d", done.Code)
	}
	kept := cookie(done, rememberCookieName)
	if kept == nil || !kept.HttpOnly || !kept.Secure || kept.SameSite != http.SameSiteLaxMode || kept.Domain != "" || kept.MaxAge != int(rememberFor/time.Second) {
		t.Fatalf("remember cookie = %+v", kept)
	}
	if got := remembered(kept); got != "Foo@"+testHome {
		t.Errorf("remembered %q, want what was typed, tidied", got)
	}
	// The cookie for the trip is done with.
	if c := cookie(done, tryingCookieName); c == nil || c.MaxAge >= 0 {
		t.Errorf("trying cookie after the sign-in = %+v, want it cleared", c)
	}

	// A sign-in that is refused leaves what was remembered alone.
	rec = f.login("someone-else@"+testHome, "", testOrigin, kept)
	tr = trip{pending: cookie(rec, pendingCookieName), nonce: f.rp.signed[len(f.rp.signed)-1].Nonce}
	f.callback(tr, f.signIn(tr, lkFoo, func(l *login) { l.info.Claims = nil }))
	refused := f.do(httptest.NewRequest(http.MethodGet, "/auth/linkkeys/finish", nil), tr.pending, cookie(rec, tryingCookieName), kept)
	if cookie(refused, session.CookieName) != nil || cookie(refused, rememberCookieName) != nil {
		t.Error("a refused sign-in changed what is remembered")
	}

	// A sign-in that went to one domain does not remember an account at
	// another, whatever the browser's cookie says.
	rec = f.login("foo@"+testHome, "", testOrigin)
	tr = trip{pending: cookie(rec, pendingCookieName), nonce: f.rp.signed[len(f.rp.signed)-1].Nonce}
	f.callback(tr, f.signIn(tr, lkFoo, nil))
	swapped := accountCookie(tryingCookieName, "mallory@elsewhere.example", pendingLifetime)
	done = f.do(httptest.NewRequest(http.MethodGet, "/auth/linkkeys/finish", nil), tr.pending, swapped)
	if cookie(done, session.CookieName) == nil {
		t.Fatal("the sign-in did not finish")
	}
	if cookie(done, rememberCookieName) != nil {
		t.Error("an account at another domain was remembered")
	}
}

// The human check a Slack member takes is not a sign-in, and remembers
// nothing.
func TestCheck_RemembersNothing(t *testing.T) {
	f := newFixture(t)
	m := f.member("U1")
	rec := f.do(httptest.NewRequest(http.MethodGet, StartPath+"?account="+url.QueryEscape("foo@"+testHome), nil), m.cookie)
	if cookie(rec, tryingCookieName) != nil || cookie(rec, rememberCookieName) != nil {
		t.Error("a human check set a sign-in's cookies")
	}
}

// What comes back in a cookie is read as strictly as what is typed.
func TestRememberedAccount_ReadsOnlyAccounts(t *testing.T) {
	read := func(value string) string {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: rememberCookieName, Value: value})
		return RememberedAccount(req)
	}
	enc := func(s string) string { return accountCookie(rememberCookieName, s, time.Hour).Value }
	for in, want := range map[string]string{
		enc("foo@" + testHome):                 "foo@" + testHome,
		enc(testHome):                          testHome,
		enc("Foo.Bar@" + testHome):             "Foo.Bar@" + testHome,
		enc("foo@not a domain"):                "",
		enc("<script>@" + testHome):            "<script>@" + testHome, // a name, shown as text
		enc("foo\x00\n@" + testHome):           "",
		enc(strings.Repeat("a", 400) + "@x.y"): "",
		"not base64!!":                         "",
		"":                                     "",
	} {
		if got := read(in); got != want {
			t.Errorf("read(%q) = %q, want %q", in, got, want)
		}
	}
	if RememberedAccount(httptest.NewRequest(http.MethodGet, "/", nil)) != "" {
		t.Error("no cookie should be no account")
	}
}
