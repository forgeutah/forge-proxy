package sshservice

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/forgeutah/forge-proxy/internal/sshkey"
	"github.com/forgeutah/forge-proxy/internal/user"
)

const (
	bbsToken   = "bbs-token-0123456789abcdef0123456789abcdef"
	otherToken = "other-token-0123456789abcdef0123456789abcd"
)

type fakeKeys struct {
	byFP    map[string]*sshkey.Key
	touched []string
	err     error
}

func (f *fakeKeys) Get(_ context.Context, fp string) (*sshkey.Key, error) {
	if f.err != nil {
		return nil, f.err
	}
	if k, ok := f.byFP[fp]; ok {
		return k, nil
	}
	return nil, sshkey.ErrNotFound
}

func (f *fakeKeys) TouchLastUsed(_ context.Context, fp string) error {
	f.touched = append(f.touched, fp)
	return nil
}

type fakeUsers map[int64]*user.User

func (f fakeUsers) Get(_ context.Context, id int64) (*user.User, error) {
	if u, ok := f[id]; ok {
		return u, nil
	}
	return nil, user.ErrNotFound
}

type fakeEnroller struct {
	fingerprint, keyType string
	publicKey            []byte
	calls                int
}

func (f *fakeEnroller) Mint(fp, kt string, pub []byte) (string, error) {
	f.fingerprint, f.keyType, f.publicKey = fp, kt, pub
	f.calls++
	return "tok123", nil
}

func (f *fakeEnroller) EnrollURL(token string) string {
	return "https://auth.test/ssh/enroll/" + token
}

func newKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sshPub, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

type fixture struct {
	keys   *fakeKeys
	users  fakeUsers
	enroll *fakeEnroller
	mux    *http.ServeMux
}

func newFixture() *fixture {
	f := &fixture{keys: &fakeKeys{byFP: map[string]*sshkey.Key{}}, users: fakeUsers{}, enroll: &fakeEnroller{}, mux: http.NewServeMux()}
	New(map[string]string{"bbs": bbsToken, "other": otherToken}, f.keys, f.users, f.enroll).Mount(f.mux)
	return f
}

func (f *fixture) do(method, target, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	return rec
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("body is not an error JSON: %q", rec.Body.String())
	}
	return e.Error
}

func TestEveryRouteRequiresAServiceToken(t *testing.T) {
	f := newFixture()
	pub, line := newKey(t)
	fp := ssh.FingerprintSHA256(pub)
	f.keys.byFP[fp] = &sshkey.Key{UserID: 7, Fingerprint: fp}
	f.users[7] = &user.User{ID: 7, Email: "a@example.com"}

	routes := []struct{ method, target, body string }{
		{"GET", "/internal/ssh/identity?fingerprint=" + url.QueryEscape(fp), ""},
		{"POST", "/internal/ssh/enroll", `{"public_key":"` + line + `"}`},
	}
	badTokens := map[string]string{
		"none":             "",
		"wrong":            "not-the-token-0123456789abcdef0123456789",
		"prefix of a real": bbsToken[:len(bbsToken)-1],
		"real plus suffix": bbsToken + "x",
	}
	for _, r := range routes {
		for name, tok := range badTokens {
			rec := f.do(r.method, r.target, tok, r.body)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s with %s token: status %d, want 401", r.method, r.target, name, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "a@example.com") {
				t.Errorf("%s leaked identity to an unauthenticated caller", r.target)
			}
		}
		// A scheme other than Bearer is not accepted even with a real token.
		req := httptest.NewRequest(r.method, r.target, strings.NewReader(r.body))
		req.Header.Set("Authorization", "Basic "+bbsToken)
		rec := httptest.NewRecorder()
		f.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s with Basic scheme: status %d, want 401", r.target, rec.Code)
		}
	}
	if f.enroll.calls != 0 || len(f.keys.touched) != 0 {
		t.Errorf("unauthenticated requests had side effects: mint=%d touched=%v", f.enroll.calls, f.keys.touched)
	}
	// Either configured service's token works.
	for _, tok := range []string{bbsToken, otherToken} {
		if rec := f.do("GET", routes[0].target, tok, ""); rec.Code != http.StatusOK {
			t.Errorf("valid token rejected: %d %s", rec.Code, rec.Body.String())
		}
	}
}

func TestIdentityLookup(t *testing.T) {
	f := newFixture()
	pub, _ := newKey(t)
	fp := ssh.FingerprintSHA256(pub)
	target := "/internal/ssh/identity?fingerprint=" + url.QueryEscape(fp)

	// Unknown key.
	rec := f.do("GET", target, bbsToken, "")
	if rec.Code != http.StatusNotFound || errorCode(t, rec) != "unknown_key" {
		t.Fatalf("unknown key: %d %s", rec.Code, rec.Body.String())
	}

	// Registered key.
	f.keys.byFP[fp] = &sshkey.Key{UserID: 42, Fingerprint: fp}
	f.users[42] = &user.User{ID: 42, Email: "alice@example.com", Name: "Alíce", AvatarURL: "https://a/b.png",
		SlackUserID: "U1", SlackTeamID: "T1", Roles: []string{"admin", "founder"}}
	rec = f.do("GET", target, bbsToken, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var id Identity
	if err := json.Unmarshal(rec.Body.Bytes(), &id); err != nil {
		t.Fatal(err)
	}
	if id.UserID != 42 || id.Email != "alice@example.com" || id.Name != "Alíce" || id.AvatarURL != "https://a/b.png" ||
		id.SlackUserID != "U1" || id.SlackTeamID != "T1" || len(id.Roles) != 2 || id.Roles[0] != "admin" {
		t.Errorf("identity = %+v", id)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}
	if len(f.keys.touched) != 1 || f.keys.touched[0] != fp {
		t.Errorf("last-used not stamped: %v", f.keys.touched)
	}

	// A user with no roles serialises as [], not null.
	f.users[42].Roles = nil
	rec = f.do("GET", target, bbsToken, "")
	if !strings.Contains(rec.Body.String(), `"roles":[]`) {
		t.Errorf("roles should be an empty array: %s", rec.Body.String())
	}

	// A key whose owner no longer exists signs nobody in.
	delete(f.users, 42)
	rec = f.do("GET", target, bbsToken, "")
	if rec.Code != http.StatusNotFound {
		t.Errorf("orphaned key: status %d, want 404", rec.Code)
	}

	// Store failure is a 500, never a 404 (which would trigger enrollment).
	f.keys.err = errors.New("disk on fire")
	rec = f.do("GET", target, bbsToken, "")
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("store failure: status %d, want 500", rec.Code)
	}
}

func TestIdentityRejectsMalformedFingerprints(t *testing.T) {
	f := newFixture()
	for _, fp := range []string{"", "SHA256:short", "MD5:aa:bb", "SHA256:" + strings.Repeat("A", 44), "SHA256:" + strings.Repeat("!", 43), strings.Repeat("A", 50)} {
		rec := f.do("GET", "/internal/ssh/identity?fingerprint="+url.QueryEscape(fp), bbsToken, "")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("fingerprint %q: status %d, want 400", fp, rec.Code)
		}
	}
}

func TestEnrollMintsALinkForTheKeyItWasGiven(t *testing.T) {
	f := newFixture()
	pub, line := newKey(t)
	fp := ssh.FingerprintSHA256(pub)

	rec := f.do("POST", "/internal/ssh/enroll", bbsToken, `{"public_key":"`+line+` clint@laptop"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var e Enrollment
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	if e.Fingerprint != fp || e.EnrollURL != "https://auth.test/ssh/enroll/tok123" || e.ExpiresIn != 600 {
		t.Errorf("enrollment = %+v", e)
	}
	// The token is bound to the fingerprint the proxy computed, and to the
	// exact key bytes, not to anything the caller asserted.
	if f.enroll.fingerprint != fp || f.enroll.keyType != "ssh-ed25519" || string(f.enroll.publicKey) != string(pub.Marshal()) {
		t.Errorf("minted for fp=%q type=%q", f.enroll.fingerprint, f.enroll.keyType)
	}

	// An already-registered key is not re-enrolled.
	f.keys.byFP[fp] = &sshkey.Key{UserID: 1, Fingerprint: fp}
	rec = f.do("POST", "/internal/ssh/enroll", bbsToken, `{"public_key":"`+line+`"}`)
	if rec.Code != http.StatusConflict || errorCode(t, rec) != "already_registered" {
		t.Errorf("registered key: %d %s", rec.Code, rec.Body.String())
	}
	if f.enroll.calls != 1 {
		t.Errorf("mint calls = %d, want 1", f.enroll.calls)
	}
}

func TestEnrollRejectsBadInput(t *testing.T) {
	f := newFixture()

	// Build a certificate for a real key: it must not be enrollable.
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	pub, _ := newKey(t)
	cert := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, ValidPrincipals: []string{"x"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	certLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))

	cases := map[string]string{
		"not json":       `nope`,
		"missing key":    `{}`,
		"garbage key":    `{"public_key":"ssh-ed25519 not-base64!!"}`,
		"a certificate":  `{"public_key":"` + certLine + `"}`,
		"oversized body": `{"public_key":"` + strings.Repeat("A", maxBody) + `"}`,
	}
	for name, body := range cases {
		rec := f.do("POST", "/internal/ssh/enroll", bbsToken, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (%s)", name, rec.Code, rec.Body.String())
		}
	}
	if f.enroll.calls != 0 {
		t.Errorf("bad input minted %d tokens", f.enroll.calls)
	}
	// Wrong methods are not routed.
	if rec := f.do("GET", "/internal/ssh/enroll", bbsToken, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET enroll: status %d, want 405", rec.Code)
	}
	if rec := f.do("POST", "/internal/ssh/identity", bbsToken, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST identity: status %d, want 405", rec.Code)
	}
}
