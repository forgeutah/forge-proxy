package sshenroll

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/forgeutah/forge-proxy/internal/httplog"
	"github.com/forgeutah/forge-proxy/internal/session"
	"github.com/forgeutah/forge-proxy/internal/sshkey"
	"github.com/forgeutah/forge-proxy/internal/user"
)

// SessionLookup is the minimal contract the enrollment handlers need from
// the session store. Declared as an interface so tests can stub without
// pulling in the full session machinery.
type SessionLookup interface {
	Get(ctx context.Context, id string) (*session.Session, error)
}

// UserLookup is the minimal contract for resolving a session.UserID to a
// concrete user row. The handlers only need Get; declaring an interface
// keeps test wiring small.
type UserLookup interface {
	Get(ctx context.Context, id int64) (*user.User, error)
}

// KeyStore is the subset of sshkey.Store the handlers need.
type KeyStore interface {
	Add(ctx context.Context, userID int64, fingerprint, keyType string, publicKey []byte, label string) (*sshkey.Key, error)
	Get(ctx context.Context, fingerprint string) (*sshkey.Key, error)
}

// Handlers wires the in-memory token store to the session/user/key stores
// and serves the enrollment routes:
//
//	GET  /ssh/enroll/<token>           — show the fingerprint; sign in, or confirm
//	POST /ssh/enroll/<token>/complete  — the confirmation: bind the key
//
// The handlers also expose the token store directly so the SSH server (U6)
// can mint tokens when a connection offers an unregistered key.
type Handlers struct {
	Tokens   *Store
	Sessions SessionLookup
	Users    UserLookup
	Keys     KeyStore
	AuthHost string // e.g. "auth.forgeut.dev" — used to build the return_to URL
}

// New constructs a Handlers ready to serve.
func New(tokens *Store, sessions SessionLookup, users UserLookup, keys KeyStore, authHost string) *Handlers {
	return &Handlers{
		Tokens:   tokens,
		Sessions: sessions,
		Users:    users,
		Keys:     keys,
		AuthHost: authHost,
	}
}

// Mount registers the enrollment routes on mux.
func (h *Handlers) Mount(mux *http.ServeMux) {
	mux.Handle("POST /ssh/enroll/{token}/complete", http.HandlerFunc(h.HandleComplete))
	// Links from before the confirmation was a POST: back to the page
	// that asks.
	mux.Handle("GET /ssh/enroll/{token}/complete", http.HandlerFunc(h.handleOldComplete))
	mux.Handle("GET /ssh/enroll/{token}", http.HandlerFunc(h.HandleStart))
}

// member returns the signed-in member, or nil.
func (h *Handlers) member(r *http.Request) *user.User {
	if h.Sessions == nil || h.Users == nil {
		return nil
	}
	sessID, ok := session.Read(r)
	if !ok {
		return nil
	}
	sess, err := h.Sessions.Get(r.Context(), sessID)
	if err != nil || sess == nil {
		return nil
	}
	u, err := h.Users.Get(r.Context(), sess.UserID)
	if err != nil || u == nil {
		return nil
	}
	return u
}

// HandleStart (GET /ssh/enroll/<token>) renders the enrollment card with the
// offered fingerprint. A visitor who is not signed in gets a link to the
// sign-in page, which offers every way of signing in the proxy has and
// brings them back here. A signed-in member gets the button that registers
// the key to them.
//
// The token is NOT consumed here — Peek lets us look up the fingerprint
// while leaving the token live for the confirmation. Unknown, missing, or
// expired tokens render an identical "this link is invalid" page; no info
// leak about whether the token ever existed.
//
// Cache-Control: no-store because the rendered fingerprint is bound to a
// single in-flight enrollment and intermediaries must not serve it to
// anyone else.
func (h *Handlers) HandleStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	token := r.PathValue("token")
	enroll, err := h.Tokens.Peek(token)
	if err != nil {
		h.writeInvalidLink(w, r)
		return
	}

	if u := h.member(r); u != nil {
		writePageCSP(w, http.StatusOK,
			confirmPage(enroll.Fingerprint, memberLabel(u), h.completePath(token)),
			confirmCSP)
		return
	}
	writePage(w, http.StatusOK, startPage(enroll.Fingerprint, h.signInURL(token)))
}

// handleOldComplete (GET /ssh/enroll/<token>/complete) is where a link from
// an older build lands. Registering a key takes the member's say-so on the
// page that shows the fingerprint, so it goes there.
func (h *Handlers) handleOldComplete(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/ssh/enroll/"+url.PathEscape(r.PathValue("token")), http.StatusSeeOther)
}

// HandleComplete (POST /ssh/enroll/<token>/complete) is the member pressing
// the button on the enrollment page. Order of operations:
//
//  1. Check the Origin header: only this host's own page may ask. A link
//     alone must never register a key: whoever sent it would be handing
//     the member's account to a key of their own.
//  2. Resolve the signed-in member; send anyone else back to the page.
//  3. Consume the token (single-use); on miss, render the invalid-link
//     page (could be expired, could be already-used).
//  4. Register the key via sshkey.Add. On ErrFingerprintTaken, look up
//     the existing owner — if same user, treat as success (idempotent
//     retry); else render an error page.
func (h *Handlers) HandleComplete(w http.ResponseWriter, r *http.Request) {
	logger := httplog.FromContext(r.Context())
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	token := r.PathValue("token")

	if origin := r.Header.Get("Origin"); origin != "https://"+h.AuthHost {
		logger.Warn("ssh_enroll_complete_origin_mismatch", "got", origin)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	u := h.member(r)
	if u == nil {
		// The session ended between the page and the button.
		http.Redirect(w, r, "/ssh/enroll/"+url.PathEscape(token), http.StatusSeeOther)
		return
	}

	enroll, err := h.Tokens.Consume(token)
	if err != nil {
		logger.Info("ssh_enroll_token_consume_failed",
			"token", httplog.SSHEnrollmentToken(token),
			"user_id", u.ID,
			"error", err.Error())
		h.writeInvalidLink(w, r)
		return
	}

	label := "enrolled from " + shortUserAgent(r.UserAgent())
	if _, err := h.Keys.Add(r.Context(), u.ID, enroll.Fingerprint, enroll.KeyType, enroll.PublicKey, label); err != nil {
		if errors.Is(err, sshkey.ErrFingerprintTaken) {
			// Idempotent re-enrollment: if the key is already bound to
			// the signed-in user, render the success page. If it
			// belongs to someone else, surface a friendly error
			// without revealing who owns it.
			existing, lookupErr := h.Keys.Get(r.Context(), enroll.Fingerprint)
			if lookupErr == nil && existing != nil && existing.UserID == u.ID {
				logger.Info("ssh_enroll_idempotent_reregister",
					"user_id", u.ID,
					"fingerprint", enroll.Fingerprint)
				h.writeSuccess(w, r, enroll.Fingerprint)
				return
			}
			logger.Warn("ssh_enroll_key_owned_by_other_user",
				"user_id", u.ID,
				"fingerprint", enroll.Fingerprint)
			h.writeKeyTaken(w, r)
			return
		}
		logger.Error("ssh_enroll_key_add_failed",
			"user_id", u.ID,
			"fingerprint", enroll.Fingerprint,
			"error", err.Error())
		h.writeInvalidLink(w, r)
		return
	}

	logger.Info("ssh_enroll_completed",
		"user_id", u.ID,
		"fingerprint", enroll.Fingerprint,
		"key_type", enroll.KeyType)

	h.writeSuccess(w, r, enroll.Fingerprint)
}

// completePath is where the enrollment page's button posts.
func (h *Handlers) completePath(token string) string {
	return "/ssh/enroll/" + url.PathEscape(token) + "/complete"
}

// signInURL is the sign-in page, set to come back to the enrollment page.
// It is the page and not /auth/login so that the member chooses how to sign
// in: Slack, or LinkKeys where that is on. The return address matches the
// auth.Validate rules, so the validator accepts it without a special case.
func (h *Handlers) signInURL(token string) string {
	return "/?return_to=" + url.QueryEscape(h.EnrollURL(token))
}

func memberLabel(u *user.User) string {
	switch {
	case u.Name != "" && u.Email != "":
		return u.Name + " (" + u.Email + ")"
	case u.Email != "":
		return u.Email
	case u.Name != "":
		return u.Name
	}
	return "your Forge account"
}

// EnrollURL is the operator-facing helper used by the SSH server to build
// the URL it embeds in the keyboard-interactive challenge. Exposed as a
// method on Handlers so callers don't reinvent the path shape.
func (h *Handlers) EnrollURL(token string) string {
	return "https://" + h.AuthHost + "/ssh/enroll/" + url.PathEscape(token)
}

// Mint forwards to the underlying token store. Exposing it on Handlers
// (instead of asking callers to reach into Tokens directly) lets the SSH
// server depend on a single small interface rather than the full store.
func (h *Handlers) Mint(fingerprint, keyType string, publicKey []byte) (string, error) {
	return h.Tokens.Mint(fingerprint, keyType, publicKey)
}

func (h *Handlers) writeInvalidLink(w http.ResponseWriter, _ *http.Request) {
	writePage(w, http.StatusNotFound, invalidLinkPage())
}

func (h *Handlers) writeKeyTaken(w http.ResponseWriter, _ *http.Request) {
	writePage(w, http.StatusConflict, keyTakenPage())
}

func (h *Handlers) writeSuccess(w http.ResponseWriter, _ *http.Request, fingerprint string) {
	writePage(w, http.StatusOK, successPage(fingerprint))
}

// shortUserAgent collapses the User-Agent header to a short identifier
// suitable for the SSH key's `label` column. We don't store the full UA
// string — that gets long and isn't useful in the admin CLI.
func shortUserAgent(ua string) string {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return "unknown"
	}
	if len(ua) > 64 {
		return ua[:64]
	}
	return ua
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
