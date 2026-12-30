package appsignin

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/forgeutah/forge-proxy/internal/session"
	"github.com/forgeutah/forge-proxy/internal/user"
)

const (
	redirect = "forgebbs://signed-in"
	verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	state    = "state-0123456789"
)

func challenge(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type fakeSessions struct {
	byID    map[string]*session.Session
	created []*session.Session
}

func (f *fakeSessions) Get(_ context.Context, id string) (*session.Session, error) {
	if s, ok := f.byID[id]; ok {
		return s, nil
	}
	return nil, errors.New("no such session")
}

func (f *fakeSessions) Create(_ context.Context, userID int64, _, _ string) (*session.Session, error) {
	s := &session.Session{ID: "app-session-" + string(rune('a'+len(f.created))), UserID: userID, ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
	f.created = append(f.created, s)
	return s, nil
}

type fakeUsers struct{}

func (fakeUsers) Get(_ context.Context, id int64) (*user.User, error) {
	if id != 7 {
		return nil, errors.New("no such user")
	}
	return &user.User{ID: 7, Name: "Ada <Lovelace>", Email: "ada@example.com"}, nil
}

type fixture struct {
	h        *Handlers
	mux      *http.ServeMux
	sessions *fakeSessions
	now      time.Time
}

func newFixture() *fixture {
	f := &fixture{
		sessions: &fakeSessions{byID: map[string]*session.Session{"browser": {ID: "browser", UserID: 7}}},
		now:      time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC),
	}
	f.h = New(Options{
		Clients:  map[string]string{"Forge BBS": redirect},
		Sessions: f.sessions, Users: fakeUsers{},
		AuthHost: "auth.forgeut.dev", BaseDomain: "forgeut.dev", CookieDomain: ".forgeut.dev",
		Now: func() time.Time { return f.now },
	})
	f.mux = http.NewServeMux()
	f.h.Mount(f.mux, nil)
	return f
}

func startQuery(redirectURI, chal, st string) string {
	return url.Values{"redirect_uri": {redirectURI}, "code_challenge": {chal}, "state": {st}}.Encode()
}

func (f *fixture) do(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w
}

func signedIn(r *http.Request) *http.Request {
	r.AddCookie(&http.Cookie{Name: session.CookieName, Value: "browser"})
	return r
}

func post(path string, form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

var codeRe = regexp.MustCompile(`href="forgebbs://signed-in\?code=([A-Za-z0-9_-]+)&amp;state=([^"]+)"`)

// confirm presses the button as the signed-in member and returns the code
// the page would hand the app.
func (f *fixture) confirm(t *testing.T) string {
	t.Helper()
	r := signedIn(post("/auth/app/start", url.Values{"redirect_uri": {redirect}, "code_challenge": {challenge(verifier)}, "state": {state}}))
	r.Header.Set("Origin", "https://auth.forgeut.dev")
	w := f.do(r)
	if w.Code != http.StatusOK {
		t.Fatalf("confirm: status %d, body %s", w.Code, w.Body)
	}
	m := codeRe.FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatalf("confirm: no link to the app in %s", w.Body)
	}
	if m[2] != state {
		t.Fatalf("confirm: state %q, want %q", m[2], state)
	}
	if !strings.Contains(w.Body.String(), `<meta http-equiv="refresh" content="0;url=forgebbs://signed-in?code=`+m[1]) {
		t.Fatalf("confirm: the page does not send the browser to the app")
	}
	return m[1]
}

func TestStartSendsASignedOutBrowserToSignIn(t *testing.T) {
	f := newFixture()
	w := f.do(httptest.NewRequest(http.MethodGet, "/auth/app/start?"+startQuery(redirect, challenge(verifier), state), nil))
	if w.Code != http.StatusFound {
		t.Fatalf("status %d, want 302", w.Code)
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	if loc.Path != "/auth/login" {
		t.Fatalf("sent to %q, want /auth/login", loc)
	}
	back, err := url.Parse(loc.Query().Get("return_to"))
	if err != nil || back.Scheme != "https" || back.Host != "auth.forgeut.dev" || back.Path != "/auth/app/start" {
		t.Fatalf("return_to %q does not come back here", loc.Query().Get("return_to"))
	}
	if got := back.Query(); got.Get("redirect_uri") != redirect || got.Get("code_challenge") != challenge(verifier) || got.Get("state") != state {
		t.Fatalf("return_to lost the request: %v", got)
	}
}

func TestStartAsksASignedInMember(t *testing.T) {
	f := newFixture()
	w := f.do(signedIn(httptest.NewRequest(http.MethodGet, "/auth/app/start?"+startQuery(redirect, challenge(verifier), state), nil)))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		"Sign in to Forge BBS?",
		"Ada &lt;Lovelace&gt;", "ada@example.com",
		`<form method="post" action="/auth/app/start">`,
		`name="code_challenge" value="` + challenge(verifier) + `"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page is missing %q", want)
		}
	}
	if strings.Contains(body, "<Lovelace>") {
		t.Error("the member's name is not escaped")
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self'") {
		t.Errorf("the page's policy does not let its form post: %s", csp)
	}
	// Under "no-referrer" a browser sends "Origin: null" with this form's
	// POST, and the Origin check on the other end refuses it: the button
	// would answer "forbidden" to every member who pressed it.
	if rp := w.Header().Get("Referrer-Policy"); rp != "same-origin" {
		t.Errorf("Referrer-Policy = %q on a page whose button is checked by Origin, want same-origin", rp)
	}
	if len(f.sessions.created) != 0 {
		t.Error("looking at the page made a session")
	}
}

func TestStartRefusesWhatItDoesNotKnow(t *testing.T) {
	f := newFixture()
	good := challenge(verifier)
	for name, q := range map[string]string{
		"another app's address": startQuery("evil://signed-in", good, state),
		"a web address":         startQuery("https://evil.example/", good, state),
		"a longer address":      startQuery(redirect+"/more", good, state),
		"no address":            startQuery("", good, state),
		"a short challenge":     startQuery(redirect, "abc", state),
		"no state":              startQuery(redirect, good, ""),
		"a state with markup":   startQuery(redirect, good, `"><script>alert(1)</script>`),
	} {
		t.Run(name, func(t *testing.T) {
			w := f.do(signedIn(httptest.NewRequest(http.MethodGet, "/auth/app/start?"+q, nil)))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400", w.Code)
			}
			if w.Header().Get("Location") != "" {
				t.Fatal("a bad request was sent somewhere")
			}
			if strings.Contains(w.Body.String(), "evil") || strings.Contains(w.Body.String(), "<script>") {
				t.Fatal("the page repeats what the request said")
			}
		})
	}
}

func TestConfirmNeedsThisSitesOwnForm(t *testing.T) {
	f := newFixture()
	form := url.Values{"redirect_uri": {redirect}, "code_challenge": {challenge(verifier)}, "state": {state}}
	for name, origin := range map[string]string{"none": "", "another site": "https://evil.example", "a sibling site": "https://bbs.forgeut.dev"} {
		t.Run(name, func(t *testing.T) {
			r := signedIn(post("/auth/app/start", form))
			if origin != "" {
				r.Header.Set("Origin", origin)
			}
			if w := f.do(r); w.Code != http.StatusForbidden {
				t.Fatalf("status %d, want 403", w.Code)
			}
		})
	}
}

func TestConfirmNeedsASession(t *testing.T) {
	f := newFixture()
	r := post("/auth/app/start", url.Values{"redirect_uri": {redirect}, "code_challenge": {challenge(verifier)}, "state": {state}})
	r.Header.Set("Origin", "https://auth.forgeut.dev")
	w := f.do(r)
	if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "code=") {
		t.Fatalf("status %d, body %s", w.Code, w.Body)
	}
}

func TestTokenGivesAWebViewTheCookie(t *testing.T) {
	f := newFixture()
	code := f.confirm(t)
	w := f.do(post("/auth/app/token", url.Values{"code": {code}, "code_verifier": {verifier}, "return_to": {"https://bbs.forgeut.dev/t/12"}}))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://bbs.forgeut.dev/t/12" {
		t.Fatalf("status %d to %q", w.Code, w.Header().Get("Location"))
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("%d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != session.CookieName || c.Value != "app-session-a" || c.Domain != "forgeut.dev" || !c.HttpOnly || !c.Secure {
		t.Fatalf("cookie %+v", c)
	}
	if c.Value == "browser" {
		t.Fatal("the app was given the browser's session")
	}
	if got := f.sessions.created[0].UserID; got != 7 {
		t.Fatalf("session for user %d, want 7", got)
	}
}

func TestTokenGivesAnAppTheSession(t *testing.T) {
	f := newFixture()
	code := f.confirm(t)
	w := f.do(post("/auth/app/token", url.Values{"code": {code}, "code_verifier": {verifier}}))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d, body %s", w.Code, w.Body)
	}
	var got tokenResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Session != "app-session-a" || got.ExpiresAt.IsZero() {
		t.Fatalf("answer %+v", got)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("a cookie was set for an app that keeps the session itself")
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the answer may be cached")
	}
}

func TestTokenRefuses(t *testing.T) {
	other := "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210"
	cases := map[string]func(f *fixture, code string) url.Values{
		"another verifier": func(_ *fixture, code string) url.Values {
			return url.Values{"code": {code}, "code_verifier": {other}}
		},
		"no verifier": func(_ *fixture, code string) url.Values {
			return url.Values{"code": {code}}
		},
		"a made-up code": func(_ *fixture, _ string) url.Values {
			return url.Values{"code": {"not-a-code"}, "code_verifier": {verifier}}
		},
		"a code past its time": func(f *fixture, code string) url.Values {
			f.now = f.now.Add(codeTTL)
			return url.Values{"code": {code}, "code_verifier": {verifier}}
		},
		"a return address off the domain": func(_ *fixture, code string) url.Values {
			return url.Values{"code": {code}, "code_verifier": {verifier}, "return_to": {"https://evil.example/"}}
		},
	}
	for name, form := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture()
			w := f.do(post("/auth/app/token", form(f, f.confirm(t))))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400", w.Code)
			}
			if len(f.sessions.created) != 0 || len(w.Result().Cookies()) != 0 {
				t.Fatal("a refused exchange still signed someone in")
			}
		})
	}
}

func TestACodeIsSpentOnce(t *testing.T) {
	f := newFixture()
	code := f.confirm(t)
	form := url.Values{"code": {code}, "code_verifier": {verifier}}
	if w := f.do(post("/auth/app/token", form)); w.Code != http.StatusOK {
		t.Fatalf("first use: status %d", w.Code)
	}
	if w := f.do(post("/auth/app/token", form)); w.Code != http.StatusBadRequest {
		t.Fatalf("second use: status %d, want 400", w.Code)
	}
	if len(f.sessions.created) != 1 {
		t.Fatalf("%d sessions, want 1", len(f.sessions.created))
	}
}

func TestAWrongVerifierCostsTheCode(t *testing.T) {
	f := newFixture()
	code := f.confirm(t)
	wrong := "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210"
	f.do(post("/auth/app/token", url.Values{"code": {code}, "code_verifier": {wrong}}))
	if w := f.do(post("/auth/app/token", url.Values{"code": {code}, "code_verifier": {verifier}})); w.Code != http.StatusBadRequest {
		t.Fatalf("the code survived a wrong guess: status %d", w.Code)
	}
}
