package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/forgeutah/forge-proxy/internal/config"
	"github.com/forgeutah/forge-proxy/internal/session"
	"github.com/forgeutah/forge-proxy/internal/sshservice"
	"github.com/forgeutah/forge-proxy/internal/user"
)

const wiringServiceToken = "wiring-test-token-0123456789abcdef0123456789"

// TestSSHServiceAPI_DisabledMountsNothing: with no SSH_SERVICE_TOKENS the
// /internal/ssh routes do not exist and no enrollment handlers are created.
func TestSSHServiceAPI_DisabledMountsNothing(t *testing.T) {
	keys, users, sessions := sshWiringStores(t)
	mux := http.NewServeMux()
	if h := mountSSHServiceAPI(&config.Config{AuthHost: "auth.test"}, mux, keys, users, sessions, nil); h != nil {
		t.Fatal("enrollment handlers were created with no service tokens")
	}
	for _, target := range []string{"/internal/ssh/identity?fingerprint=x", "/internal/ssh/enroll"} {
		req := httptest.NewRequest("GET", target, nil)
		req.Header.Set("Authorization", "Bearer "+wiringServiceToken)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404 when the API is off", target, rec.Code)
		}
	}
}

// TestSSHServiceAPI_EndToEnd walks the whole code-link flow against real
// stores with the SSH proxy off: an app starts enrollment for an unknown key,
// the member opens the link and completes it with a signed-in session, and
// the app's identity lookup then resolves the key to that member.
func TestSSHServiceAPI_EndToEnd(t *testing.T) {
	keys, users, sessions := sshWiringStores(t)
	cfg := &config.Config{
		AuthHost:         "auth.test",
		SSHServiceTokens: map[string]string{"bbs": wiringServiceToken},
	}
	mux := http.NewServeMux()
	enrollH := mountSSHServiceAPI(cfg, mux, keys, users, sessions, nil)
	if enrollH == nil {
		t.Fatal("no enrollment handlers: the link the API returns would 404")
	}
	enrollH.Mount(mux)

	call := func(method, target, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if strings.HasPrefix(target, "/internal/") {
			req.Header.Set("Authorization", "Bearer "+wiringServiceToken)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if method == "POST" && !strings.HasPrefix(target, "/internal/") {
			// The enrollment page's own button.
			req.Header.Set("Origin", "https://auth.test")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	fp := ssh.FingerprintSHA256(sshPub)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	identityURL := "/internal/ssh/identity?fingerprint=" + url.QueryEscape(fp)

	// 1. The key is unknown.
	if rec := call("GET", identityURL, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("identity before enrollment: %d %s", rec.Code, rec.Body.String())
	}

	// 2. The app starts enrollment and gets a link on the auth host.
	rec := call("POST", "/internal/ssh/enroll", `{"public_key":"`+line+`"}`, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body.String())
	}
	var enrollment sshservice.Enrollment
	if err := json.Unmarshal(rec.Body.Bytes(), &enrollment); err != nil {
		t.Fatal(err)
	}
	link, err := url.Parse(enrollment.EnrollURL)
	if err != nil || link.Scheme != "https" || link.Host != "auth.test" || enrollment.Fingerprint != fp {
		t.Fatalf("enrollment = %+v", enrollment)
	}

	// 3. The member opens it and sees the fingerprint of the key they hold.
	rec = call("GET", link.Path, "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), fp) {
		t.Fatalf("enrollment page: %d, fingerprint shown = %v", rec.Code, strings.Contains(rec.Body.String(), fp))
	}

	// 4. Without a session the page sends them to sign in, and neither
	// the button nor the old link binds anything.
	if !strings.Contains(rec.Body.String(), `href="/?return_to=`) {
		t.Fatalf("enrollment page has no way to sign in")
	}
	for _, method := range []string{"POST", "GET"} {
		rec = call(method, link.Path+"/complete", "", nil)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != link.Path {
			t.Fatalf("%s complete without session: %d Location=%q", method, rec.Code, rec.Header().Get("Location"))
		}
	}
	if rec := call("GET", identityURL, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("key was bound without a signed-in member: %d", rec.Code)
	}

	// 5. Signed in, completing binds the key to that member.
	ctx := context.Background()
	alice, err := users.UpsertFromOIDC(ctx, user.OIDCClaims{SlackUserID: "U1", SlackTeamID: "T1", Email: "alice@example.com", Name: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := sessions.Create(ctx, alice.ID, "test-agent", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: session.CookieName, Value: sess.ID}
	// A link alone registers nothing, signed in or not: it leads back to
	// the page, which now asks Alice by name.
	if rec := call("GET", link.Path+"/complete", "", cookie); rec.Code != http.StatusSeeOther {
		t.Fatalf("GET complete, signed in: %d, want a redirect to the page", rec.Code)
	}
	if rec := call("GET", identityURL, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("a link alone bound the key: %d", rec.Code)
	}
	if rec := call("GET", link.Path, "", cookie); !strings.Contains(rec.Body.String(), "Alice") || !strings.Contains(rec.Body.String(), `<form method="post"`) {
		t.Fatalf("enrollment page, signed in, does not ask Alice to confirm")
	}
	rec = call("POST", link.Path+"/complete", "", cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Key registered") {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}

	// 6. The app's next poll resolves the key to Alice.
	rec = call("GET", identityURL, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("identity after enrollment: %d %s", rec.Code, rec.Body.String())
	}
	var id sshservice.Identity
	if err := json.Unmarshal(rec.Body.Bytes(), &id); err != nil {
		t.Fatal(err)
	}
	if id.UserID != alice.ID || id.Email != "alice@example.com" || id.Name != "Alice" || id.SlackUserID != "U1" {
		t.Fatalf("identity = %+v", id)
	}

	// 7. The link is single-use, and the key cannot be enrolled again.
	if rec := call("POST", link.Path+"/complete", "", cookie); rec.Code != http.StatusNotFound {
		t.Errorf("second use of the link: %d, want 404", rec.Code)
	}
	if rec := call("POST", "/internal/ssh/enroll", `{"public_key":"`+line+`"}`, nil); rec.Code != http.StatusConflict {
		t.Errorf("re-enrolling a bound key: %d, want 409", rec.Code)
	}

	// 8. Removing the key (the admin off-boarding path) signs it out.
	if err := keys.Remove(ctx, fp); err != nil {
		t.Fatal(err)
	}
	if rec := call("GET", identityURL, "", nil); rec.Code != http.StatusNotFound {
		t.Errorf("identity after key removal: %d, want 404", rec.Code)
	}
}
