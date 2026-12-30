package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/forgeutah/forge-proxy/internal/linkkeys"
)

// stubGate is a HumanGate that returns err and records who it was asked
// about.
type stubGate struct {
	err   error
	calls []string
}

func (g *stubGate) Check(_ context.Context, sessionID string, userID int64) error {
	g.calls = append(g.calls, sessionID)
	return g.err
}

// requireHuman turns the fixture's upstream into a "human" one behind gate.
func (f *proxyFixture) requireHuman(gate HumanGate) {
	entry := f.cfg.UpstreamMap["deuce.forgeutah.tech"]
	entry.RequireHuman = true
	f.cfg.UpstreamMap["deuce.forgeutah.tech"] = entry
	f.proxy = New(f.cfg, f.sessions, f.users)
	f.proxy.Human = gate
}

func (f *proxyFixture) serve(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	f.proxy.ServeHTTP(w, r)
	return w
}

func TestHuman_Passes_Forwards(t *testing.T) {
	f := newProxyFixture(t)
	gate := &stubGate{}
	f.requireHuman(gate)

	w := f.serve(f.signedInRequest(http.MethodGet, "https://deuce.forgeutah.tech/foo"))
	if w.Code != http.StatusOK || len(*f.received) != 1 {
		t.Fatalf("status = %d, upstream saw %d; want 200 and 1", w.Code, len(*f.received))
	}
	if len(gate.calls) != 1 || gate.calls[0] != f.sessionID {
		t.Errorf("gate calls = %v, want one for the session", gate.calls)
	}
}

func TestHuman_NotAsked_ForOtherUpstreams(t *testing.T) {
	f := newProxyFixture(t)
	gate := &stubGate{err: linkkeys.ErrNotHuman}
	f.proxy.Human = gate // upstream has no "human" option

	w := f.serve(f.signedInRequest(http.MethodGet, "https://deuce.forgeutah.tech/foo"))
	if w.Code != http.StatusOK || len(gate.calls) != 0 {
		t.Fatalf("status = %d, gate calls = %d; want 200 and 0", w.Code, len(gate.calls))
	}
}

// Every way of failing the check ends before the upstream: no request, and
// no session touch.
func TestHuman_Failures_NeverContactUpstream(t *testing.T) {
	cases := map[string]struct {
		err        error
		method     string
		header     [2]string
		wantStatus int
	}{
		"check needed, page load":      {linkkeys.ErrCheckNeeded, http.MethodGet, [2]string{"Sec-Fetch-Mode", "navigate"}, http.StatusFound},
		"check needed, old browser":    {linkkeys.ErrCheckNeeded, http.MethodGet, [2]string{"Accept", "text/html,application/xhtml+xml"}, http.StatusFound},
		"check needed, script request": {linkkeys.ErrCheckNeeded, http.MethodGet, [2]string{"Sec-Fetch-Mode", "cors"}, http.StatusForbidden},
		"check needed, api client":     {linkkeys.ErrCheckNeeded, http.MethodGet, [2]string{"Accept", "application/json"}, http.StatusForbidden},
		"check needed, form post":      {linkkeys.ErrCheckNeeded, http.MethodPost, [2]string{"Sec-Fetch-Mode", "navigate"}, http.StatusForbidden},
		"not vouched for":              {linkkeys.ErrNotHuman, http.MethodGet, [2]string{"Sec-Fetch-Mode", "navigate"}, http.StatusForbidden},
		"rp server down":               {linkkeys.ErrUnavailable, http.MethodGet, [2]string{"Sec-Fetch-Mode", "navigate"}, http.StatusServiceUnavailable},
		"anything else":                {errors.New("disk on fire"), http.MethodGet, [2]string{"Sec-Fetch-Mode", "navigate"}, http.StatusServiceUnavailable},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newProxyFixture(t)
			f.requireHuman(&stubGate{err: tc.err})
			r := f.signedInRequest(tc.method, "https://deuce.forgeutah.tech/foo?x=1")
			r.Header.Set(tc.header[0], tc.header[1])

			w := f.serve(r)
			if w.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", w.Code, tc.wantStatus)
			}
			if len(*f.received) != 0 {
				t.Errorf("upstream saw %d requests, want 0", len(*f.received))
			}
			if f.sessions.touched != 0 {
				t.Errorf("session touched %d times, want 0", f.sessions.touched)
			}
			if tc.wantStatus == http.StatusFound {
				loc, err := url.Parse(w.Header().Get("Location"))
				if err != nil || loc.Host != "auth.forgeutah.tech" || loc.Path != linkkeys.StartPath ||
					loc.Query().Get("return_to") != "https://deuce.forgeutah.tech/foo?x=1" {
					t.Errorf("redirect = %q, want the check's start with return_to", w.Header().Get("Location"))
				}
			} else if w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("refusal is cacheable")
			}
		})
	}
}

// A "human" upstream with no gate behind it is closed, not open.
func TestHuman_NoGate_Refuses(t *testing.T) {
	f := newProxyFixture(t)
	f.requireHuman(nil)
	w := f.serve(f.signedInRequest(http.MethodGet, "https://deuce.forgeutah.tech/foo"))
	if w.Code != http.StatusServiceUnavailable || len(*f.received) != 0 {
		t.Fatalf("status = %d, upstream saw %d; want 503 and 0", w.Code, len(*f.received))
	}
}

// The role check comes first: a member without the role learns nothing from
// the human check, and it is not run for them.
func TestHuman_RunsAfterRoleCheck(t *testing.T) {
	f := newProxyFixture(t)
	f.requireRoles("ai-dev")
	gate := &stubGate{}
	f.requireHuman(gate)
	f.users.setRoles(f.user.ID, []string{"member"})

	w := f.serve(f.signedInRequest(http.MethodGet, "https://deuce.forgeutah.tech/foo"))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "ai-dev") {
		t.Fatalf("status = %d, want the role denial", w.Code)
	}
	if len(gate.calls) != 0 {
		t.Errorf("the human gate ran for a member without the role")
	}

	// With the role, both gates apply.
	f.users.setRoles(f.user.ID, []string{"ai-dev"})
	gate.err = linkkeys.ErrNotHuman
	if w := f.serve(f.signedInRequest(http.MethodGet, "https://deuce.forgeutah.tech/foo")); w.Code != http.StatusForbidden {
		t.Fatalf("role but not human: status = %d, want 403", w.Code)
	}
	if len(*f.received) != 0 {
		t.Errorf("upstream saw %d requests, want 0", len(*f.received))
	}
}
