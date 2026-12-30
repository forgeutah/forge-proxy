package config

import (
	"strings"
	"testing"
)

var (
	fpA = strings.Repeat("a1", 32)
	fpB = strings.Repeat("b2", 32)
)

const testAppAccount = "0198c3de-371b-7191-b62f-e080c07ba053"

// testSecret is the secret half of a token. It appears in no error message.
var testSecret = strings.Repeat("s3cr3t-", 6) + "x"

var testToken = testAppAccount + "." + testSecret

func linkKeysEnv(t *testing.T, extra map[string]string) map[string]string {
	env := validEnv(t)
	env["LINKKEYS_RP_ADDR"] = "linkkeys.forgeutah.tech"
	env["LINKKEYS_RP_FINGERPRINTS"] = fpA + ", " + strings.ToUpper(fpB)
	env["LINKKEYS_RP_API_KEY"] = testToken
	env["LINKKEYS_RP_DOMAIN"] = "ForgeUtah.tech"
	env["LINKKEYS_APP_ID"] = "forge-proxy"
	for k, v := range extra {
		env[k] = v
	}
	return env
}

func TestLinkKeys_OffByDefault(t *testing.T) {
	// The other LINKKEYS_* variables alone do not switch it on.
	env := validEnv(t)
	env["LINKKEYS_RP_API_KEY"] = testToken
	cfg, err := setEnv(t, env)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LinkKeys != nil {
		t.Errorf("LinkKeys = %+v, want nil without LINKKEYS_RP_ADDR", cfg.LinkKeys)
	}
}

func TestLinkKeys_Load(t *testing.T) {
	cfg, err := setEnv(t, linkKeysEnv(t, nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	lk := cfg.LinkKeys
	if lk.RPAddr != "linkkeys.forgeutah.tech:4987" {
		t.Errorf("RPAddr = %q, want the default port added", lk.RPAddr)
	}
	if len(lk.RPFingerprints) != 2 || lk.RPFingerprints[0] != fpA || lk.RPFingerprints[1] != fpB {
		t.Errorf("RPFingerprints = %v, want both, lowercase", lk.RPFingerprints)
	}
	if lk.RPDomain != "forgeutah.tech" || lk.AppAccountID != testAppAccount || lk.AppID != "forge-proxy" {
		t.Errorf("LinkKeys = %+v", lk)
	}

	if lk.SignIn {
		t.Error("SignIn is on without LINKKEYS_SIGN_IN")
	}
	// Without pins in the environment they come from DNS at run time.
	if cfg, err := setEnv(t, linkKeysEnv(t, map[string]string{"LINKKEYS_RP_FINGERPRINTS": ""})); err != nil || len(cfg.LinkKeys.RPFingerprints) != 0 {
		t.Errorf("no LINKKEYS_RP_FINGERPRINTS: %v", err)
	}
	if cfg, err := setEnv(t, linkKeysEnv(t, map[string]string{"LINKKEYS_SIGN_IN": "1"})); err != nil || !cfg.LinkKeys.SignIn {
		t.Errorf("LINKKEYS_SIGN_IN=1: %v", err)
	}
	if _, err := setEnv(t, linkKeysEnv(t, map[string]string{"LINKKEYS_SIGN_IN": "maybe"})); err == nil {
		t.Error("LINKKEYS_SIGN_IN=maybe was accepted")
	}

	cfg, err = setEnv(t, linkKeysEnv(t, map[string]string{"LINKKEYS_RP_ADDR": "10.0.0.5:9000"}))
	if err != nil || cfg.LinkKeys.RPAddr != "10.0.0.5:9000" {
		t.Errorf("explicit port: %v, %v", cfg, err)
	}
}

// The account id is the first half of the token: an operator who has the
// token does not also have to find the UUID.
func TestLinkKeys_AccountIDComesFromTheToken(t *testing.T) {
	cfg, err := setEnv(t, linkKeysEnv(t, nil))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LinkKeys.AppAccountID != testAppAccount || !cfg.LinkKeys.TokenWellFormed() {
		t.Errorf("AppAccountID = %q, well-formed = %v", cfg.LinkKeys.AppAccountID, cfg.LinkKeys.TokenWellFormed())
	}

	// Given as well, and the same (in any case): fine.
	if _, err := setEnv(t, linkKeysEnv(t, map[string]string{"LINKKEYS_APP_ACCOUNT_ID": strings.ToUpper(testAppAccount)})); err != nil {
		t.Errorf("matching LINKKEYS_APP_ACCOUNT_ID: %v", err)
	}

	// An old short-prefix token carries no account id, so it is needed.
	legacy := "0a1b2c3d." + testSecret
	if _, err := setEnv(t, linkKeysEnv(t, map[string]string{"LINKKEYS_RP_API_KEY": legacy})); err == nil {
		t.Error("a legacy token with no LINKKEYS_APP_ACCOUNT_ID was accepted")
	}
	cfg, err = setEnv(t, linkKeysEnv(t, map[string]string{"LINKKEYS_RP_API_KEY": legacy, "LINKKEYS_APP_ACCOUNT_ID": testAppAccount}))
	if err != nil || cfg.LinkKeys.AppAccountID != testAppAccount || !cfg.LinkKeys.TokenWellFormed() {
		t.Errorf("legacy token with its account id: %v", err)
	}

	// A malformed token beside an explicit account id still starts, so
	// that a bad paste cannot take the whole proxy down. It is reported as
	// not well-formed, which main logs.
	cfg, err = setEnv(t, linkKeysEnv(t, map[string]string{"LINKKEYS_RP_API_KEY": "abcdefgh" + testToken, "LINKKEYS_APP_ACCOUNT_ID": testAppAccount}))
	if err != nil || cfg.LinkKeys.TokenWellFormed() {
		t.Errorf("malformed token with an explicit account id: err = %v, well-formed = %v", err, cfg != nil && cfg.LinkKeys.TokenWellFormed())
	}
}

func TestLinkKeys_Invalid(t *testing.T) {
	cases := map[string]struct {
		env  map[string]string
		want string
	}{
		"short fingerprint":    {map[string]string{"LINKKEYS_RP_FINGERPRINTS": "abc123"}, "is not a fingerprint"},
		"no api key":           {map[string]string{"LINKKEYS_RP_API_KEY": ""}, "LINKKEYS_RP_API_KEY is required"},
		"no rp domain":         {map[string]string{"LINKKEYS_RP_DOMAIN": ""}, "LINKKEYS_RP_DOMAIN is required"},
		"rp domain is a url":   {map[string]string{"LINKKEYS_RP_DOMAIN": "https://forgeutah.tech"}, "is not a domain name"},
		"bad port":             {map[string]string{"LINKKEYS_RP_ADDR": "host:notaport"}, "LINKKEYS_RP_ADDR"},
		"app account a name":   {map[string]string{"LINKKEYS_APP_ACCOUNT_ID": "forge-proxy"}, "is not a UUID"},
		"another account's id": {map[string]string{"LINKKEYS_APP_ACCOUNT_ID": "11111111-1111-4111-8111-111111111111"}, "is not the account LINKKEYS_RP_API_KEY belongs to"},
		// Eight stray characters in front of a good token, as a paste left them.
		"token with stray characters": {map[string]string{"LINKKEYS_RP_API_KEY": "abcdefgh" + testToken}, "check the token for stray characters"},
		"token is the secret alone":   {map[string]string{"LINKKEYS_RP_API_KEY": testSecret}, "cannot be read from it"},
		"no app id":                   {map[string]string{"LINKKEYS_APP_ID": ""}, "LINKKEYS_APP_ID is required"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := setEnv(t, linkKeysEnv(t, tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one containing %q", err, tc.want)
			}
			if strings.Contains(err.Error(), testSecret) {
				t.Errorf("error leaks the API key: %v", err)
			}
		})
	}
}

func TestUpstreams_HumanOption(t *testing.T) {
	m, err := parseUpstreams("a.example=http://a:1|admin,ops|human;b.example=http://b:1|*|human;c.example=http://c:1|*;d.example=http://d:1")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	a, b, c, d := m["a.example"], m["b.example"], m["c.example"], m["d.example"]
	if !a.RequireHuman || len(a.RequiredRoles) != 2 {
		t.Errorf("a = %+v, want roles and human", a)
	}
	if !b.RequireHuman || b.Gated() {
		t.Errorf("b = %+v, want human and no role gate", b)
	}
	if c.RequireHuman || c.Gated() || d.RequireHuman || d.Gated() {
		t.Errorf("c = %+v, d = %+v, want neither gated", c, d)
	}

	for raw, want := range map[string]string{
		"a.example=http://a:1|admin|robot": "unknown option",
		"a.example=http://a:1||human":      "empty role list",
		"a.example=http://a:1|admin,*":     "must be the whole role list",
	} {
		if _, err := parseUpstreams(raw); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want one containing %q", raw, err, want)
		}
	}
}

// A "human" upstream cannot be served without a LinkKeys RP to ask.
func TestUpstreams_HumanNeedsLinkKeys(t *testing.T) {
	env := validEnv(t)
	env["UPSTREAMS"] = "deuce.forgeutah.tech=http://deuce:8080|*|human"
	if _, err := setEnv(t, env); err == nil || !strings.Contains(err.Error(), "needs LINKKEYS_RP_ADDR") {
		t.Fatalf("err = %v, want the missing-LinkKeys error", err)
	}
	if _, err := setEnv(t, linkKeysEnv(t, map[string]string{"UPSTREAMS": env["UPSTREAMS"]})); err != nil {
		t.Fatalf("with LinkKeys configured: %v", err)
	}
}

func TestValidDomain(t *testing.T) {
	for _, ok := range []string{"example.com", "id.forgeutah.tech", "a-b.example.co"} {
		if !ValidDomain(ok) {
			t.Errorf("ValidDomain(%q) = false", ok)
		}
	}
	for _, bad := range []string{
		"", "localhost", "Example.com", "example.com:443", "example.com/x", "user@example.com",
		"-a.example.com", "a..example.com", "127.0.0.1", "example.com.", "exa mple.com",
		strings.Repeat("a.", 130) + "com",
	} {
		if ValidDomain(bad) {
			t.Errorf("ValidDomain(%q) = true", bad)
		}
	}
}
