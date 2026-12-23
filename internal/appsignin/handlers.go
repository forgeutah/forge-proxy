package appsignin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/forgeutah/forge-proxy/internal/auth"
	"github.com/forgeutah/forge-proxy/internal/httplog"
	"github.com/forgeutah/forge-proxy/internal/session"
	"github.com/forgeutah/forge-proxy/internal/user"
)

// Sessions is what the handlers need of the session store.
type Sessions interface {
	Get(ctx context.Context, id string) (*session.Session, error)
	Create(ctx context.Context, userID int64, userAgent, ip string) (*session.Session, error)
}

// Users is what the handlers need of the user store.
type Users interface {
	Get(ctx context.Context, id int64) (*user.User, error)
}

// Handlers serves the three routes. Build it with New.
type Handlers struct {
	// clients is redirect_uri -> the app's name, as the member is shown it.
	clients      map[string]string
	sessions     Sessions
	users        Users
	authHost     string
	baseDomain   string
	cookieDomain string
	codes        *codes
}

// Options is what New needs.
type Options struct {
	// Clients is the apps that may sign in: name -> redirect_uri, as
	// config.AppSignInClients holds them.
	Clients      map[string]string
	Sessions     Sessions
	Users        Users
	AuthHost     string // "auth.forgeut.dev"
	BaseDomain   string // "forgeut.dev": where a session may be sent on to
	CookieDomain string // ".forgeut.dev"
	Now          func() time.Time
}

// New returns handlers for the apps in o.Clients.
func New(o Options) *Handlers {
	byURI := make(map[string]string, len(o.Clients))
	for name, uri := range o.Clients {
		byURI[uri] = name
	}
	return &Handlers{
		clients: byURI, sessions: o.Sessions, users: o.Users,
		authHost: o.AuthHost, baseDomain: o.BaseDomain, cookieDomain: o.CookieDomain,
		codes: newCodes(o.Now),
	}
}

// Mount registers the routes on the auth host's mux. limit, when not nil,
// is a per-address limit on the code exchange, the one route a guess could
// be tried against.
func (h *Handlers) Mount(mux *http.ServeMux, limit *httplog.RateLimiter) {
	var token http.Handler = http.HandlerFunc(h.HandleToken)
	if limit != nil {
		token = httplog.RateLimitMiddleware(limit, token)
	}
	mux.HandleFunc("GET /auth/app/start", h.HandleStart)
	mux.HandleFunc("POST /auth/app/start", h.HandleConfirm)
	mux.Handle("POST /auth/app/token", token)
}

// request is what the app asks for, once checked.
type request struct {
	redirectURI string
	challenge   string
	state       string
	app         string // the client's name
}

var (
	// A SHA-256, base64url without padding.
	challengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	// RFC 7636's verifier: 43 to 128 unreserved characters.
	verifierRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	// The app's own value, given back to it untouched. Kept to characters
	// that need no escaping anywhere it is put.
	stateRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{8,128}$`)
)

// parse reads and checks the three values, from the query or a posted form.
func (h *Handlers) parse(get func(string) string) (request, bool) {
	q := request{
		redirectURI: get("redirect_uri"),
		challenge:   get("code_challenge"),
		state:       get("state"),
	}
	name, known := h.clients[q.redirectURI]
	if !known || !challengeRe.MatchString(q.challenge) || !stateRe.MatchString(q.state) {
		return request{}, false
	}
	q.app = name
	return q, true
}

// member returns who the browser is signed in as, or nil.
func (h *Handlers) member(r *http.Request) *user.User {
	id, ok := session.Read(r)
	if !ok {
		return nil
	}
	sess, err := h.sessions.Get(r.Context(), id)
	if err != nil || sess == nil {
		return nil
	}
	u, err := h.users.Get(r.Context(), sess.UserID)
	if err != nil || u == nil {
		return nil
	}
	return u
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

// HandleStart (GET /auth/app/start) is where the app sends the browser. A
// browser that is not signed in goes through the ordinary sign-in and comes
// back here. One that is gets a page asking whether the app may sign in.
//
// A request that does not check out gets an error page. It is never sent on
// to the redirect_uri it names: that is the one thing in it not to trust.
func (h *Handlers) HandleStart(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	q, ok := h.parse(r.URL.Query().Get)
	if !ok {
		writeCard(w, http.StatusBadRequest, badRequestPage(), "")
		return
	}
	u := h.member(r)
	if u == nil {
		back := url.URL{Scheme: "https", Host: h.authHost, Path: "/auth/app/start", RawQuery: url.Values{
			"redirect_uri":   {q.redirectURI},
			"code_challenge": {q.challenge},
			"state":          {q.state},
		}.Encode()}
		http.Redirect(w, r, "/auth/login?return_to="+url.QueryEscape(back.String()), http.StatusFound)
		return
	}
	writeCard(w, http.StatusOK, confirmPage(q, u), formCSP)
}

// HandleConfirm (POST /auth/app/start) is the member pressing the button.
// It issues the code and shows a page that sends the browser to the app.
//
// The Origin check is what makes the button the member's own: a page on
// another site cannot post this form for them.
func (h *Handlers) HandleConfirm(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	logger := httplog.FromContext(r.Context())
	if origin := r.Header.Get("Origin"); origin != "https://"+h.authHost {
		logger.Warn("auth/app/start: origin mismatch", "got", origin)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		writeCard(w, http.StatusBadRequest, badRequestPage(), "")
		return
	}
	q, ok := h.parse(r.PostForm.Get)
	if !ok {
		writeCard(w, http.StatusBadRequest, badRequestPage(), "")
		return
	}
	u := h.member(r)
	if u == nil {
		// Signed out between the page and the button. Start again.
		writeCard(w, http.StatusUnauthorized, signedOutPage(), "")
		return
	}
	code, err := h.codes.mint(grant{userID: u.ID, challenge: q.challenge, redirectURI: q.redirectURI})
	if err != nil {
		logger.Error("auth/app/start: minting code", "error", err.Error())
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	logger.Info("auth/app/start: code issued", "user_id", u.ID, "app", q.app)

	// redirect_uri is one of the operator's own, so it parses.
	to, _ := url.Parse(q.redirectURI)
	v := to.Query()
	v.Set("code", code)
	v.Set("state", q.state)
	to.RawQuery = v.Encode()
	writeCard(w, http.StatusOK, openAppPage(q.app, to.String()), "")
}

// tokenResponse is what an app that keeps the session itself gets.
type tokenResponse struct {
	// Session is the value of the forge_session cookie.
	Session   string    `json:"session"`
	ExpiresAt time.Time `json:"expires_at"`
}

// HandleToken (POST /auth/app/token) is the app spending its code. The
// form carries code and code_verifier, and optionally return_to.
//
// With return_to the answer is for a web view: the session cookie, set as
// any sign-in sets it, and a redirect to return_to (a Forge site, checked
// as sign-in checks it). An app whose window is a web view posts this form
// from the window and is signed in when the page arrives.
//
// Without it the answer is JSON, for an app that keeps the session itself
// and sends it as the cookie on its own requests.
//
// Nothing here looks at the browser's cookies or its Origin: the code and
// the verifier together are the credential, and only the app has both.
func (h *Handlers) HandleToken(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	logger := httplog.FromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	verifier := r.PostForm.Get("code_verifier")
	if !verifierRe.MatchString(verifier) {
		tokenError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	// Spent before it is checked, so a wrong verifier costs the code.
	g, ok := h.codes.spend(r.PostForm.Get("code"))
	if !ok {
		tokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(g.challenge)) != 1 {
		logger.Warn("auth/app/token: verifier does not match", "user_id", g.userID)
		tokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	}

	returnTo := r.PostForm.Get("return_to")
	if returnTo != "" {
		checked, err := auth.Validate(returnTo, h.baseDomain)
		if err != nil {
			tokenError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		returnTo = checked
	}

	sess, err := h.sessions.Create(r.Context(), g.userID, r.Header.Get("User-Agent"), httplog.ClientIP(r))
	if err != nil {
		logger.Error("auth/app/token: session create", "error", err.Error(), "user_id", g.userID)
		tokenError(w, http.StatusInternalServerError, "server_error")
		return
	}
	logger.Info("auth/app/token: sign-in succeeded",
		"user_id", g.userID,
		"app", h.clients[g.redirectURI],
		"session_id", httplog.SessionID(sess.ID))

	if returnTo != "" {
		session.Set(w, sess.ID, sess.ExpiresAt, h.cookieDomain)
		http.Redirect(w, r, returnTo, http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(tokenResponse{Session: sess.ID, ExpiresAt: sess.ExpiresAt})
}

// tokenError answers the exchange with OAuth's error shape. The codes say
// no more than "the request was malformed" or "that code is no good".
func tokenError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
