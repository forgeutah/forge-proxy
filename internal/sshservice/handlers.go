package sshservice

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/forgeutah/forge-proxy/internal/httplog"
	"github.com/forgeutah/forge-proxy/internal/sshenroll"
	"github.com/forgeutah/forge-proxy/internal/sshkey"
	"github.com/forgeutah/forge-proxy/internal/user"
)

// KeyStore is the subset of sshkey.Store the API needs.
type KeyStore interface {
	Get(ctx context.Context, fingerprint string) (*sshkey.Key, error)
	TouchLastUsed(ctx context.Context, fingerprint string) error
}

// UserStore resolves a key's owner.
type UserStore interface {
	Get(ctx context.Context, id int64) (*user.User, error)
}

// Enroller mints enrollment tokens and builds their URLs. *sshenroll.Handlers
// satisfies it.
type Enroller interface {
	Mint(fingerprint, keyType string, publicKey []byte) (string, error)
	EnrollURL(token string) string
}

// maxBody bounds the enroll request. An RSA-16384 authorized_keys line is
// under 3 KB; 16 KB leaves room without inviting abuse.
const maxBody = 16 << 10

// Handlers serves the service API.
type Handlers struct {
	// tokens holds SHA-256 digests of the configured bearer tokens, so the
	// comparison is constant-time regardless of token length.
	tokens []serviceToken
	keys   KeyStore
	users  UserStore
	enroll Enroller
}

type serviceToken struct {
	name   string
	digest [sha256.Size]byte
}

// New constructs Handlers. tokens maps service name to bearer token.
func New(tokens map[string]string, keys KeyStore, users UserStore, enroll Enroller) *Handlers {
	h := &Handlers{keys: keys, users: users, enroll: enroll}
	for name, tok := range tokens {
		h.tokens = append(h.tokens, serviceToken{name: name, digest: sha256.Sum256([]byte(tok))})
	}
	sort.Slice(h.tokens, func(i, j int) bool { return h.tokens[i].name < h.tokens[j].name })
	return h
}

// Mount registers the two routes on mux.
func (h *Handlers) Mount(mux *http.ServeMux) {
	mux.Handle("GET /internal/ssh/identity", h.authenticated(h.handleIdentity))
	mux.Handle("POST /internal/ssh/enroll", h.authenticated(h.handleEnroll))
}

// service returns the name of the service whose token the request carries,
// or "" when it carries none. Every configured token is compared, with no
// early exit, so timing does not reveal which (if any) matched.
func (h *Handlers) service(r *http.Request) string {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || raw == "" {
		return ""
	}
	got := sha256.Sum256([]byte(raw))
	name := ""
	for _, t := range h.tokens {
		if subtle.ConstantTimeCompare(got[:], t.digest[:]) == 1 {
			name = t.name
		}
	}
	return name
}

type handlerFunc func(w http.ResponseWriter, r *http.Request, service string)

func (h *Handlers) authenticated(next handlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		service := h.service(r)
		if service == "" {
			httplog.FromContext(r.Context()).Warn("ssh_service_unauthorized",
				"path", r.URL.Path, "remote_addr", httplog.ClientIP(r))
			w.Header().Set("WWW-Authenticate", `Bearer realm="forge-proxy ssh service"`)
			writeJSON(w, http.StatusUnauthorized, errorBody{Error: "unauthorized"})
			return
		}
		next(w, r, service)
	})
}

// Identity is the JSON body of a successful identity lookup. It carries the
// same facts as the X-Forge-* HTTP headers.
type Identity struct {
	UserID      int64    `json:"user_id"`
	Email       string   `json:"email"`
	Name        string   `json:"name"`
	AvatarURL   string   `json:"avatar_url"`
	SlackUserID string   `json:"slack_user_id"`
	SlackTeamID string   `json:"slack_team_id"`
	Roles       []string `json:"roles"`
}

type errorBody struct {
	Error string `json:"error"`
}

// handleIdentity answers "who owns this key?". 404 unknown_key means the key
// is not registered, which is the caller's cue to start enrollment.
func (h *Handlers) handleIdentity(w http.ResponseWriter, r *http.Request, service string) {
	logger := httplog.FromContext(r.Context())
	fp := r.URL.Query().Get("fingerprint")
	if !validFingerprint(fp) {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "bad_fingerprint"})
		return
	}
	key, err := h.keys.Get(r.Context(), fp)
	if errors.Is(err, sshkey.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, errorBody{Error: "unknown_key"})
		return
	}
	if err != nil || key == nil {
		logger.Error("ssh_service_key_lookup_failed", "service", service, "fingerprint", fp, "error", errString(err))
		writeJSON(w, http.StatusInternalServerError, errorBody{Error: "internal"})
		return
	}
	u, err := h.users.Get(r.Context(), key.UserID)
	if errors.Is(err, user.ErrNotFound) || (err == nil && u == nil) {
		// A key whose owner is gone must not sign anyone in.
		logger.Warn("ssh_service_key_owner_missing", "service", service, "fingerprint", fp, "user_id", key.UserID)
		writeJSON(w, http.StatusNotFound, errorBody{Error: "unknown_key"})
		return
	}
	if err != nil {
		logger.Error("ssh_service_user_lookup_failed", "service", service, "user_id", key.UserID, "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, errorBody{Error: "internal"})
		return
	}
	if err := h.keys.TouchLastUsed(r.Context(), fp); err != nil {
		logger.Warn("ssh_service_touch_last_used_failed", "fingerprint", fp, "error", err.Error())
	}
	roles := u.Roles
	if roles == nil {
		roles = []string{}
	}
	logger.Info("ssh_service_identity", "service", service, "user_id", u.ID, "fingerprint", fp)
	writeJSON(w, http.StatusOK, Identity{
		UserID:      u.ID,
		Email:       u.Email,
		Name:        u.Name,
		AvatarURL:   u.AvatarURL,
		SlackUserID: u.SlackUserID,
		SlackTeamID: u.SlackTeamID,
		Roles:       roles,
	})
}

type enrollRequest struct {
	// PublicKey is one authorized_keys-format line: "ssh-ed25519 AAAA…".
	PublicKey string `json:"public_key"`
}

// Enrollment is the JSON body of a started enrollment.
type Enrollment struct {
	Fingerprint string `json:"fingerprint"`
	EnrollURL   string `json:"enroll_url"`
	// ExpiresIn is the link's lifetime in seconds.
	ExpiresIn int `json:"expires_in"`
}

// handleEnroll starts linking a key. The proxy computes the fingerprint from
// the key itself, so the page the member sees always matches the key that
// will be bound. 409 already_registered means the key already has an owner:
// the caller should look the identity up instead.
func (h *Handlers) handleEnroll(w http.ResponseWriter, r *http.Request, service string) {
	logger := httplog.FromContext(r.Context())
	var req enrollRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "bad_request"})
		return
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "bad_public_key"})
		return
	}
	if _, isCert := pub.(*ssh.Certificate); isCert {
		// A certificate is a statement by some CA, not a key a member
		// holds; binding one would bind whatever that CA signs next.
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "bad_public_key"})
		return
	}
	fp := ssh.FingerprintSHA256(pub)
	if _, err := h.keys.Get(r.Context(), fp); err == nil {
		writeJSON(w, http.StatusConflict, errorBody{Error: "already_registered"})
		return
	} else if !errors.Is(err, sshkey.ErrNotFound) {
		logger.Error("ssh_service_key_lookup_failed", "service", service, "fingerprint", fp, "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, errorBody{Error: "internal"})
		return
	}
	token, err := h.enroll.Mint(fp, pub.Type(), pub.Marshal())
	if err != nil {
		logger.Error("ssh_service_enroll_mint_failed", "service", service, "fingerprint", fp, "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, errorBody{Error: "internal"})
		return
	}
	logger.Info("ssh_service_enroll_started", "service", service, "fingerprint", fp, "key_type", pub.Type())
	writeJSON(w, http.StatusCreated, Enrollment{
		Fingerprint: fp,
		EnrollURL:   h.enroll.EnrollURL(token),
		ExpiresIn:   int(sshenroll.DefaultTTL.Seconds()),
	})
}

// validFingerprint accepts the OpenSSH SHA256 form only: "SHA256:" plus 43
// unpadded base64 characters.
func validFingerprint(fp string) bool {
	rest, ok := strings.CutPrefix(fp, "SHA256:")
	if !ok || len(rest) != 43 {
		return false
	}
	for _, c := range rest {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
		default:
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
