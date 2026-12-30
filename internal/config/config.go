// Package config loads and validates environment-driven configuration.
// Fails fast on missing or invalid values; never reads .env at runtime.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Config is the validated, immutable runtime configuration.
type Config struct {
	ListenAddr   string
	BaseDomain   string // e.g. "forgeutah.tech"
	AuthHost     string // e.g. "auth.forgeutah.tech"
	CookieDomain string // e.g. ".forgeutah.tech"

	SlackClientID     string
	SlackClientSecret string
	SlackTeamID       string

	DBPath string

	// UpstreamMap maps inbound Host header to its upstream target and the
	// roles a signed-in user must hold to reach it.
	//
	// Built from env var UPSTREAMS=host=url|role1,role2|human;host=url — see
	// parseUpstreams for the grammar. An entry with no role list is
	// reachable by any authenticated workspace member.
	UpstreamMap map[string]Upstream

	SessionLifetime    time.Duration
	SessionIdleTimeout time.Duration

	// ProxySecret is the shared secret injected as X-Forge-Proxy-Secret
	// on every outbound request. Upstream apps validate this header per
	// the Upstream-App Contract.
	ProxySecret string

	// DefaultLandingURL is where signed-in users are redirected when they
	// hit auth.forgeutah.tech/ without an explicit return_to.
	DefaultLandingURL string

	// SSHUpstreams keyed by inbound listener port. Empty when the SSH
	// subsystem is disabled (no SSH_UPSTREAMS env var set). When populated,
	// each entry's port becomes a TCP listener and connections are
	// authenticated then forwarded to the entry's Target. AllowedRoles is
	// intersected with the connecting user's roles for authorization.
	SSHUpstreams map[int]SSHUpstream

	// SSHHostKeyPath is the on-disk path where the proxy's Ed25519 host
	// key is loaded or auto-generated. Required when SSHUpstreams is
	// non-empty.
	SSHHostKeyPath string

	// SSHCAKeyPath is the on-disk path where the proxy's Ed25519 user-CA
	// key is loaded or auto-generated. Required when SSHUpstreams is
	// non-empty.
	SSHCAKeyPath string

	// SSHKnownHostsPath is the path to a hand-curated OpenSSH known_hosts
	// file used to verify outbound proxy→upstream host keys. Required
	// when SSHUpstreams is non-empty.
	SSHKnownHostsPath string

	// SSHListenAddr is the network address each per-port listener binds.
	// Defaults to 0.0.0.0 (bind on all interfaces) — operators can pin to
	// a specific NIC.
	SSHListenAddr string

	// SSHServiceTokens are the bearer tokens of Forge apps that run their
	// own SSH server and ask the proxy who a public key belongs to
	// (forge-bbs is the first). Keyed by service name, which only appears
	// in logs. Empty disables the /internal/ssh API entirely.
	SSHServiceTokens map[string]string

	// AppSignInClients are the apps that may sign a member in through
	// their browser and take the session back (internal/appsignin): a
	// desktop or phone app showing Forge sites in its own window. Keyed by
	// the name the member is shown; the value is the app's redirect URI,
	// in a scheme of its own (forgebbs://signed-in). Empty disables the
	// /auth/app routes entirely.
	AppSignInClients map[string]string

	// ClientIPHeader names a request header that carries the real client
	// address, set by a trusted proxy in front of this one (Fly-Client-IP
	// on Fly.io). Empty means the TCP peer address is the client, which is
	// right when nothing sits in front. Only set it when every request
	// reaches the proxy through something that overwrites the header:
	// anything that can connect directly can otherwise claim any address.
	ClientIPHeader string

	// SSHProxyProtocol makes every SSH listener require a PROXY protocol
	// header and take the client address from it. For a TCP forwarder
	// that sends one (Fly's proxy_proto handler); without it every SSH
	// log line would carry the forwarder's address.
	SSHProxyProtocol bool

	// LinkKeys is the optional LinkKeys sign-in configuration. Nil when
	// LINKKEYS_RP_ADDR is unset: no /auth/linkkeys routes are served.
	LinkKeys *LinkKeys

	LogLevel string
}

// LinkKeys configures the human check: a second gate, after Slack sign-in
// and roles, on the upstreams that ask for it. The proxy is an application
// of a LinkKeys server in relying-party mode. That server decides who is
// human, from the endorsement graph its operators seeded; the proxy asks it
// over TCP CSIL-RPC and enforces the answer.
type LinkKeys struct {
	// RPAddr is the RP server's CSIL-RPC listener, host:port.
	RPAddr string
	// RPDomain is the RP server's LinkKeys domain. Assertions are
	// addressed to it, and it is the only signer of a human decision the
	// proxy accepts.
	RPDomain string
	// RPFingerprints are the fingerprints of the RP domain's signing
	// keys. The server must prove one of them on every connection. Empty
	// means they are read from the fp= values of the domain's _linkkeys
	// TXT record, as every LinkKeys peer reads them; set, they are fixed
	// here and DNS is not consulted.
	RPFingerprints []string
	// RPAPIKey is the token of the proxy's application account on the RP
	// server.
	RPAPIKey string
	// AppAccountID and AppID name that application account: its permanent
	// account id on the RP domain and its application id. Assertions and
	// refresh tickets made for any other application are refused. The
	// account id is read from the token, which starts with it.
	AppAccountID string
	AppID        string

	// SignIn lets a person sign in with LinkKeys alone, with no Slack
	// account: anyone the RP domain vouches for as human becomes a member.
	// Off unless LINKKEYS_SIGN_IN is set, because it widens who can get a
	// session from "is in the Slack workspace" to that.
	SignIn bool
}

// Upstream is one entry in UpstreamMap: where to forward, and which roles
// gate the forward.
//
// RequiredRoles is an allowlist intersected with the signed-in user's roles
// before anything is proxied. Empty means ungated — any authenticated
// workspace member reaches the app, which is the pre-gating behaviour and
// the default for an entry that omits the role list.
type Upstream struct {
	Target        *url.URL
	RequiredRoles []string

	// RequireHuman is set by the "human" option: beyond the role check, the
	// member must hold a current human decision from the LinkKeys RP
	// domain for this session. Needs LINKKEYS_* to be configured.
	RequireHuman bool
}

// Gated reports whether this upstream restricts access by role. An ungated
// upstream skips the role check entirely rather than intersecting against an
// empty allowlist (which would deny everyone).
func (u Upstream) Gated() bool { return len(u.RequiredRoles) > 0 }

// Permits reports whether any of the user's roles appears in this upstream's
// allowlist. Ungated upstreams permit everyone.
//
// The allowlist is "any of", not "all of": one matching role is sufficient.
// Comparison is exact — "ai-dev-admin" does not satisfy a requirement for
// "ai-dev".
func (u Upstream) Permits(userRoles []string) bool {
	if !u.Gated() {
		return true
	}
	for _, have := range userRoles {
		if slices.Contains(u.RequiredRoles, have) {
			return true
		}
	}
	return false
}

// SSHUpstream is one row in SSHUpstreams: the listening port (carried as the
// map key), the resolved upstream target, and the allowed-roles allowlist.
type SSHUpstream struct {
	Port         int
	Target       *url.URL
	AllowedRoles []string

	// AnyMember is set by the role list "*": every signed-in member may
	// connect and AllowedRoles is empty.
	AnyMember bool

	// Reconnect is set by the "reconnect" option: the proxy keeps a
	// member's interactive session open across an upstream restart.
	Reconnect bool
}

var slackTeamPattern = regexp.MustCompile(`^T[A-Z0-9]+$`)

// roleNameRe is the canonical role-name shape for every role list this
// package parses — both the HTTP UPSTREAMS allowlist and the SSH_UPSTREAMS
// one. It mirrors internal/user's roleNameRe rather than importing it: config
// must not depend on the user store. Sharing one pattern across the two
// parsers is the point — a role name accepted by one listener but not the
// other would be a confusing way to be denied.
var roleNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// headerNameRe is deliberately narrower than an RFC 9110 token: letters,
// digits and hyphens cover every real forwarding header.
var headerNameRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// Load reads configuration from environment and returns a validated Config.
// Returns an error naming the specific environment variable on failure.
func Load() (*Config, error) {
	cfg := &Config{
		ListenAddr: getenvDefault("LISTEN_ADDR", ":8080"),
		LogLevel:   getenvDefault("LOG_LEVEL", "info"),
	}

	var errs []string
	require := func(key string, dest *string) {
		val := strings.TrimSpace(os.Getenv(key))
		if val == "" {
			errs = append(errs, fmt.Sprintf("%s is required", key))
			return
		}
		*dest = val
	}

	require("BASE_DOMAIN", &cfg.BaseDomain)
	require("AUTH_HOST", &cfg.AuthHost)
	require("SLACK_CLIENT_ID", &cfg.SlackClientID)
	require("SLACK_CLIENT_SECRET", &cfg.SlackClientSecret)
	require("SLACK_TEAM_ID", &cfg.SlackTeamID)
	require("DB_PATH", &cfg.DBPath)
	require("PROXY_SECRET", &cfg.ProxySecret)

	if cfg.BaseDomain != "" {
		cfg.CookieDomain = "." + strings.TrimPrefix(cfg.BaseDomain, ".")
	}

	if cfg.AuthHost != "" && !strings.HasSuffix(cfg.AuthHost, cfg.BaseDomain) {
		errs = append(errs, fmt.Sprintf("AUTH_HOST %q must be a subdomain of BASE_DOMAIN %q", cfg.AuthHost, cfg.BaseDomain))
	}

	if cfg.SlackTeamID != "" && !slackTeamPattern.MatchString(cfg.SlackTeamID) {
		errs = append(errs, fmt.Sprintf("SLACK_TEAM_ID %q does not match Slack's T-prefix format (e.g. T0R7GR)", cfg.SlackTeamID))
	}

	// Proxy secret minimum entropy guard. Recommended: 32+ bytes random.
	// We accept anything >= 32 chars to allow base64 / hex / passphrase variants.
	if cfg.ProxySecret != "" && len(cfg.ProxySecret) < 32 {
		errs = append(errs, fmt.Sprintf("PROXY_SECRET must be at least 32 characters (got %d); use `openssl rand -hex 32` or similar", len(cfg.ProxySecret)))
	}

	if cfg.DBPath != "" {
		dir := filepath.Dir(cfg.DBPath)
		if info, err := os.Stat(dir); err != nil {
			errs = append(errs, fmt.Sprintf("DB_PATH directory %q: %v", dir, err))
		} else if !info.IsDir() {
			errs = append(errs, fmt.Sprintf("DB_PATH directory %q is not a directory", dir))
		}
	}

	upstreamsRaw := strings.TrimSpace(os.Getenv("UPSTREAMS"))
	if upstreamsRaw == "" {
		errs = append(errs, "UPSTREAMS is required (format: host=url;host=url|role1,role2)")
	} else {
		m, err := parseUpstreams(upstreamsRaw)
		if err != nil {
			errs = append(errs, fmt.Sprintf("UPSTREAMS: %v", err))
		} else {
			cfg.UpstreamMap = m
		}
	}

	cfg.SessionLifetime = getenvDuration("SESSION_LIFETIME", 30*24*time.Hour)
	cfg.SessionIdleTimeout = getenvDuration("SESSION_IDLE_TIMEOUT", 14*24*time.Hour)

	if cfg.SessionIdleTimeout > cfg.SessionLifetime {
		errs = append(errs, fmt.Sprintf("SESSION_IDLE_TIMEOUT (%s) cannot exceed SESSION_LIFETIME (%s)", cfg.SessionIdleTimeout, cfg.SessionLifetime))
	}

	// DefaultLandingURL is where the OAuth callback lands a signed-in
	// caller when their pre-auth return_to is missing or fails validation.
	// Defaults to the auth host root — the asset handler renders the
	// portal view (signed-in status + apps list) for callers without a
	// destination, so this default is safe (no longer a redirect loop).
	// Operators can override to point at a specific upstream.
	if dl := strings.TrimSpace(os.Getenv("DEFAULT_LANDING_URL")); dl != "" {
		if _, err := url.Parse(dl); err != nil {
			errs = append(errs, fmt.Sprintf("DEFAULT_LANDING_URL %q is not a valid URL: %v", dl, err))
		} else {
			cfg.DefaultLandingURL = dl
		}
	} else if cfg.AuthHost != "" {
		cfg.DefaultLandingURL = "https://" + cfg.AuthHost + "/"
	}

	if h := strings.TrimSpace(os.Getenv("CLIENT_IP_HEADER")); h != "" {
		if !headerNameRe.MatchString(h) {
			errs = append(errs, fmt.Sprintf("CLIENT_IP_HEADER %q is not a header name (e.g. Fly-Client-IP)", h))
		} else {
			cfg.ClientIPHeader = h
		}
	}

	if raw := strings.TrimSpace(os.Getenv("SSH_PROXY_PROTOCOL")); raw != "" {
		on, err := strconv.ParseBool(raw)
		if err != nil {
			errs = append(errs, fmt.Sprintf("SSH_PROXY_PROTOCOL %q must be 1 or 0", raw))
		}
		cfg.SSHProxyProtocol = on
	}

	sshRaw := strings.TrimSpace(os.Getenv("SSH_UPSTREAMS"))
	if sshRaw != "" {
		m, err := parseSSHUpstreams(sshRaw)
		if err != nil {
			errs = append(errs, fmt.Sprintf("SSH_UPSTREAMS: %v", err))
		} else {
			cfg.SSHUpstreams = m
		}

		// The three key paths and listen addr are only required once the
		// subsystem is enabled. SSH_LISTEN_ADDR defaults to 0.0.0.0.
		cfg.SSHHostKeyPath = strings.TrimSpace(os.Getenv("SSH_HOST_KEY_PATH"))
		cfg.SSHCAKeyPath = strings.TrimSpace(os.Getenv("SSH_CA_KEY_PATH"))
		cfg.SSHKnownHostsPath = strings.TrimSpace(os.Getenv("SSH_KNOWN_HOSTS_PATH"))
		cfg.SSHListenAddr = getenvDefault("SSH_LISTEN_ADDR", "0.0.0.0")

		if cfg.SSHHostKeyPath == "" {
			errs = append(errs, "SSH_HOST_KEY_PATH is required when SSH_UPSTREAMS is set")
		}
		if cfg.SSHCAKeyPath == "" {
			errs = append(errs, "SSH_CA_KEY_PATH is required when SSH_UPSTREAMS is set")
		}
		if cfg.SSHKnownHostsPath == "" {
			errs = append(errs, "SSH_KNOWN_HOSTS_PATH is required when SSH_UPSTREAMS is set")
		}
	}

	if raw := strings.TrimSpace(os.Getenv("SSH_SERVICE_TOKENS")); raw != "" {
		m, err := parseSSHServiceTokens(raw)
		if err != nil {
			errs = append(errs, fmt.Sprintf("SSH_SERVICE_TOKENS: %v", err))
		} else {
			cfg.SSHServiceTokens = m
		}
	}

	if raw := strings.TrimSpace(os.Getenv("APP_SIGNIN_CLIENTS")); raw != "" {
		m, err := parseAppSignInClients(raw)
		if err != nil {
			errs = append(errs, fmt.Sprintf("APP_SIGNIN_CLIENTS: %v", err))
		} else {
			cfg.AppSignInClients = m
		}
	}

	if lk, lkErrs := loadLinkKeys(); len(lkErrs) > 0 {
		errs = append(errs, lkErrs...)
	} else {
		cfg.LinkKeys = lk
		// A "human" upstream with nothing to ask would either let
		// everyone in or lock everyone out. Refuse to start instead.
		for host, u := range cfg.UpstreamMap {
			if u.RequireHuman && lk == nil {
				errs = append(errs, fmt.Sprintf("UPSTREAMS: %s has the 'human' option, which needs LINKKEYS_RP_ADDR and the other LINKKEYS_* variables", host))
			}
		}
	}

	if len(errs) > 0 {
		return nil, errors.New("invalid configuration: " + strings.Join(errs, "; "))
	}
	return cfg, nil
}

// linkKeysDefaultPort is the LinkKeys protocol's TCP port.
const linkKeysDefaultPort = "4987"

// fingerprintRe is a LinkKeys key fingerprint: a SHA-256 digest in hex.
var fingerprintRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// domainRe is a DNS name of at least two labels, lowercase.
var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidDomain reports whether s is a lowercase DNS name a LinkKeys domain
// could have. It is the gate on what a member may type into the sign-in
// form, so it admits nothing that could reshape a URL: no port, path,
// userinfo or IP literal.
func ValidDomain(s string) bool {
	return len(s) <= 253 && domainRe.MatchString(s)
}

// uuidRe is a LinkKeys permanent account id.
var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// tokenRe is a LinkKeys API token: the account's permanent id, a dot, and
// 43 characters of secret.
var tokenRe = regexp.MustCompile(`^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\.[A-Za-z0-9_-]{43}$`)

// legacyTokenRe is the older kind, with a short prefix in place of the
// account id.
var legacyTokenRe = regexp.MustCompile(`^[0-9a-fA-F]{8}\.[A-Za-z0-9_-]{43}$`)

// tokenAccountID returns the account id a LinkKeys API token carries, or ""
// when the token is not of that form.
func tokenAccountID(token string) string {
	if m := tokenRe.FindStringSubmatch(token); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

// TokenWellFormed reports whether the API token has a shape the LinkKeys
// server can accept. One that has not (a stray character from a paste, a
// missing half) is refused on every call, and says so only in the server's
// "Invalid credentials".
func (l *LinkKeys) TokenWellFormed() bool {
	return tokenRe.MatchString(l.RPAPIKey) || legacyTokenRe.MatchString(l.RPAPIKey)
}

// loadLinkKeys reads the LINKKEYS_* variables. LINKKEYS_RP_ADDR switches the
// feature on; with it unset the rest are ignored and the result is nil.
// Error messages never include the API key.
func loadLinkKeys() (*LinkKeys, []string) {
	addr := strings.TrimSpace(os.Getenv("LINKKEYS_RP_ADDR"))
	if addr == "" {
		return nil, nil
	}
	var errs []string
	lk := &LinkKeys{}

	if !strings.Contains(addr, ":") {
		addr += ":" + linkKeysDefaultPort
	}
	host, port, err := net.SplitHostPort(addr)
	if n, convErr := strconv.Atoi(port); err != nil || host == "" || convErr != nil || n < 1 || n > 65535 {
		errs = append(errs, fmt.Sprintf("LINKKEYS_RP_ADDR %q must be host or host:port", addr))
	}
	lk.RPAddr = addr

	for fp := range strings.SplitSeq(os.Getenv("LINKKEYS_RP_FINGERPRINTS"), ",") {
		fp = strings.ToLower(strings.TrimSpace(fp))
		if fp == "" {
			continue
		}
		if !fingerprintRe.MatchString(fp) {
			errs = append(errs, fmt.Sprintf("LINKKEYS_RP_FINGERPRINTS: %q is not a fingerprint (64 hex characters)", fp))
			continue
		}
		lk.RPFingerprints = append(lk.RPFingerprints, fp)
	}

	lk.RPAPIKey = strings.TrimSpace(os.Getenv("LINKKEYS_RP_API_KEY"))
	if lk.RPAPIKey == "" {
		errs = append(errs, "LINKKEYS_RP_API_KEY is required when LINKKEYS_RP_ADDR is set")
	}

	lk.RPDomain = strings.ToLower(strings.TrimSpace(os.Getenv("LINKKEYS_RP_DOMAIN")))
	switch {
	case lk.RPDomain == "":
		errs = append(errs, "LINKKEYS_RP_DOMAIN is required when LINKKEYS_RP_ADDR is set")
	case !ValidDomain(lk.RPDomain):
		errs = append(errs, fmt.Sprintf("LINKKEYS_RP_DOMAIN %q is not a domain name", lk.RPDomain))
	}

	// The account id is the part of the token before the dot, so it need
	// not be given twice. LINKKEYS_APP_ACCOUNT_ID remains for a token of
	// the old short-prefix kind, which does not carry it.
	lk.AppAccountID = strings.ToLower(strings.TrimSpace(os.Getenv("LINKKEYS_APP_ACCOUNT_ID")))
	fromKey := tokenAccountID(lk.RPAPIKey)
	switch {
	case lk.AppAccountID == "" && fromKey != "":
		lk.AppAccountID = fromKey
	case lk.AppAccountID == "" && lk.RPAPIKey != "":
		errs = append(errs, "LINKKEYS_RP_API_KEY is not a token of the form <account id>.<secret>, so the account id cannot be read from it: check the token for stray characters, or set LINKKEYS_APP_ACCOUNT_ID")
	case lk.AppAccountID == "":
		// No token either: that error is already reported above.
	case !uuidRe.MatchString(lk.AppAccountID):
		errs = append(errs, fmt.Sprintf("LINKKEYS_APP_ACCOUNT_ID %q is not a UUID", lk.AppAccountID))
	case fromKey != "" && fromKey != lk.AppAccountID:
		errs = append(errs, "LINKKEYS_APP_ACCOUNT_ID is not the account LINKKEYS_RP_API_KEY belongs to; unset it and the account is read from the token")
	}

	lk.AppID = strings.TrimSpace(os.Getenv("LINKKEYS_APP_ID"))
	if lk.AppID == "" {
		errs = append(errs, "LINKKEYS_APP_ID is required when LINKKEYS_RP_ADDR is set (the application id of the proxy's application account)")
	}

	if raw := strings.TrimSpace(os.Getenv("LINKKEYS_SIGN_IN")); raw != "" {
		on, err := strconv.ParseBool(raw)
		if err != nil {
			errs = append(errs, fmt.Sprintf("LINKKEYS_SIGN_IN %q must be 1 or 0", raw))
		}
		lk.SignIn = on
	}

	if len(errs) > 0 {
		return nil, errs
	}
	return lk, nil
}

// appNameRe keeps an app's name to what is safe in a log line, an env file
// and a page: letters, digits, spaces and a little punctuation.
var appNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$`)

// webSchemes are the schemes an app's redirect URI may not use. A code sent
// to one of these goes to a web page or is run by the browser, not handed
// to an app.
var webSchemes = map[string]bool{
	"http": true, "https": true, "javascript": true, "data": true, "file": true,
	"blob": true, "about": true, "vbscript": true, "ws": true, "wss": true, "ftp": true,
}

// parseAppSignInClients parses "name=uri;name=uri" into a map keyed by the
// app's name. A redirect URI is in a scheme of the app's own
// (forgebbs://signed-in), with no query, fragment or user. Names and URIs
// are each unique: two apps answering to one URI could take each other's
// codes.
func parseAppSignInClients(raw string) (map[string]string, error) {
	out := make(map[string]string)
	seen := make(map[string]string)
	for _, entry := range strings.Split(raw, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, uri, ok := strings.Cut(entry, "=")
		name, uri = strings.TrimSpace(name), strings.TrimSpace(uri)
		if !ok || name == "" || uri == "" {
			return nil, fmt.Errorf("entry %q must be name=uri", entry)
		}
		if !appNameRe.MatchString(name) {
			return nil, fmt.Errorf("app name %q must be letters, digits, spaces, dots, dashes or underscores, at most 40", name)
		}
		u, err := url.Parse(uri)
		if err != nil || u.Scheme == "" || u.Host == "" && u.Opaque == "" && u.Path == "" {
			return nil, fmt.Errorf("redirect URI for %q is not a URI", name)
		}
		if webSchemes[strings.ToLower(u.Scheme)] {
			return nil, fmt.Errorf("redirect URI for %q must use the app's own scheme, not %s", name, u.Scheme)
		}
		if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return nil, fmt.Errorf("redirect URI for %q must have no query, fragment or user", name)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("app %q is listed twice", name)
		}
		if other, dup := seen[uri]; dup {
			return nil, fmt.Errorf("apps %q and %q share a redirect URI", other, name)
		}
		out[name] = uri
		seen[uri] = name
	}
	if len(out) == 0 {
		return nil, errors.New("no entries")
	}
	return out, nil
}

// minServiceTokenLen matches the PROXY_SECRET floor: a service token is the
// only thing standing between the internet and the key-lookup API.
const minServiceTokenLen = 32

// serviceNameRe constrains service names to something safe to put in a log
// line and an env file.
var serviceNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// parseSSHServiceTokens parses "name=token;name=token" into a map keyed by
// service name. Tokens must be at least minServiceTokenLen characters and
// unique: two services sharing a token could not be told apart in logs or
// revoked separately. Error messages never include a token.
func parseSSHServiceTokens(raw string) (map[string]string, error) {
	m := make(map[string]string)
	seen := make(map[string]string)
	for entry := range strings.SplitSeq(raw, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, token, ok := strings.Cut(entry, "=")
		name, token = strings.TrimSpace(name), strings.TrimSpace(token)
		if !ok || name == "" {
			return nil, errors.New("each entry must be name=token")
		}
		if !serviceNameRe.MatchString(name) {
			return nil, fmt.Errorf("invalid service name %q (must match %s)", name, serviceNameRe.String())
		}
		if len(token) < minServiceTokenLen {
			return nil, fmt.Errorf("token for %q must be at least %d characters (got %d); use `openssl rand -hex 32`", name, minServiceTokenLen, len(token))
		}
		if strings.ContainsAny(token, " \t") {
			return nil, fmt.Errorf("token for %q contains whitespace", name)
		}
		if _, dup := m[name]; dup {
			return nil, fmt.Errorf("duplicate service name %q", name)
		}
		if other, dup := seen[token]; dup {
			return nil, fmt.Errorf("services %q and %q share a token; give each its own", other, name)
		}
		m[name] = token
		seen[token] = name
	}
	if len(m) == 0 {
		return nil, errors.New("no entries")
	}
	return m, nil
}

// parseUpstreams parses "host=url|role1,role2;host=url" into a map keyed by
// inbound host.
//
// The entry separator is ';' (not ','), so role lists can use ','. The
// target-vs-role-list separator is '|' (not '='), so the host assignment
// `host=url` can use '='. The role list is optional: an entry with no '|' is
// ungated and reachable by any authenticated member, which is what every
// pre-gating entry means.
//
// A third segment carries options: "host=url|role1,role2|human" adds the
// LinkKeys human check to the role check. With options and no role
// restriction, the role list is "*": "host=url|*|human".
//
// The separator choice matches parseSSHUpstreams, which applies the same
// grammar to its own per-upstream role lists. Both share roleNameRe, so a
// role name valid for one listener is valid for the other.
//
// The ';' separator is a breaking change from the original ','-separated
// form. See legacyEntryErr for why an un-migrated value cannot be allowed to
// fall through to url.Parse.
func parseUpstreams(raw string) (map[string]Upstream, error) {
	m := make(map[string]Upstream)
	for entry := range strings.SplitSeq(raw, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		host, rest, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("entry %q is missing '='", entry)
		}
		// Lowercase here, not just at map-build time. Host comparison is
		// case-insensitive (RFC 7230 §5.4) and proxy.NewHostMap lowercases
		// its keys, so two entries differing only in case collapse to one
		// there. Without normalising before the duplicate check below, that
		// collapse is silent and its winner is decided by Go's randomised
		// map iteration order — a gated entry can lose its role list on an
		// unrelated restart.
		host = strings.ToLower(strings.TrimSpace(host))
		rest = strings.TrimSpace(rest)
		if host == "" || rest == "" {
			return nil, fmt.Errorf("entry %q has empty host or url", entry)
		}

		// The role list is optional; its absence means ungated. An
		// optional third segment carries options, as in SSH_UPSTREAMS.
		rawURL, rolesRaw, gated := strings.Cut(rest, "|")
		rolesRaw, optsRaw, hasOpts := strings.Cut(rolesRaw, "|")
		rawURL = strings.TrimSpace(rawURL)
		rolesRaw = strings.TrimSpace(rolesRaw)
		if rawURL == "" {
			return nil, fmt.Errorf("entry %q: empty upstream url", entry)
		}
		if err := legacyEntryErr(entry, rawURL); err != nil {
			return nil, err
		}
		requireHuman := false
		if hasOpts {
			for o := range strings.SplitSeq(optsRaw, ",") {
				switch strings.TrimSpace(o) {
				case "human":
					requireHuman = true
				default:
					return nil, fmt.Errorf("entry %q: unknown option %q (the only option is 'human')", entry, strings.TrimSpace(o))
				}
			}
		}

		u, err := url.Parse(rawURL)
		if err != nil {
			return nil, fmt.Errorf("entry %q: %v", entry, err)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("entry %q: scheme must be http or https, got %q", entry, u.Scheme)
		}
		if u.Host == "" {
			return nil, fmt.Errorf("entry %q: missing host in upstream url", entry)
		}
		if _, exists := m[host]; exists {
			return nil, fmt.Errorf("entry %q: duplicate inbound host", entry)
		}

		var roles []string
		// "*" on its own is every signed-in member, written out so that an
		// entry can carry options without a role list: host=url|*|human.
		if gated && rolesRaw != "*" {
			if rolesRaw == "" {
				return nil, fmt.Errorf("entry %q: empty role list (omit the '|' entirely to leave the app ungated, or write '*' before an option)", entry)
			}
			for r := range strings.SplitSeq(rolesRaw, ",") {
				r = strings.TrimSpace(r)
				if r == "" {
					return nil, fmt.Errorf("entry %q: empty role name", entry)
				}
				if r == "*" {
					return nil, fmt.Errorf("entry %q: '*' must be the whole role list, not one entry in it", entry)
				}
				if !roleNameRe.MatchString(r) {
					return nil, fmt.Errorf("entry %q: invalid role name %q (must match %s)", entry, r, roleNameRe.String())
				}
				roles = append(roles, r)
			}
		}

		m[host] = Upstream{Target: u, RequiredRoles: roles, RequireHuman: requireHuman}
	}
	if len(m) == 0 {
		return nil, errors.New("no valid entries")
	}
	return m, nil
}

// legacyEntryErr rejects an UPSTREAMS value still written in the original
// ','-separated entry form, naming the migration.
//
// This guard is load-bearing rather than defensive. Splitting the legacy form
// on ';' yields a single entry whose target is the entire remainder — e.g.
// "http://deuce:8080,platform.forgeut.dev=http://platform:8080". url.Parse
// accepts that as scheme "http" with host
// "deuce:8080,platform.forgeut.dev=http:", so it passes both the scheme and
// non-empty-host checks below. Without this guard the proxy boots
// "successfully" with one garbage upstream and every other app silently
// unrouted, which is far worse than refusing to start.
//
// The check is on ',' alone, not also '='. ',' was the legacy entry
// separator, so it is always present in an un-migrated multi-entry value; '='
// only ever shows up as a side effect of the same absorption and adds no
// detection power, while rejecting any upstream URL carrying a query string.
func legacyEntryErr(entry, rawURL string) error {
	if !strings.Contains(rawURL, ",") {
		return nil
	}
	return fmt.Errorf(
		"entry %q looks like the old comma-separated format; entries are now separated by ';' and an optional role list follows '|' "+
			"(old: host=url,host=url — new: host=url;host=url|role1,role2)",
		entry,
	)
}

// maxSSHPortRange caps how many ports one range entry may expand to. Every
// port becomes a bound TCP listener with its own accept-loop goroutine, so
// an unbounded range (say 1-65535) would exhaust file descriptors during
// startup rather than failing with a readable error.
const maxSSHPortRange = 256

// parsePortSpec parses the left side of an SSH_UPSTREAMS entry, which is
// either a single port ("2222") or an inclusive range ("2300-2310").
// Returns the low and high bounds — equal for a single port — and whether
// the range form was used, which determines how the target is interpreted.
func parsePortSpec(entry, portRaw string) (lo, hi int, isRange bool, err error) {
	parsePort := func(raw string) (int, error) {
		p, convErr := strconv.Atoi(strings.TrimSpace(raw))
		if convErr != nil {
			return 0, fmt.Errorf("entry %q: invalid port %q: %v", entry, raw, convErr)
		}
		if p < 1 || p > 65535 {
			return 0, fmt.Errorf("entry %q: port %d out of range (1-65535)", entry, p)
		}
		return p, nil
	}

	loRaw, hiRaw, isRange := strings.Cut(portRaw, "-")
	if !isRange {
		p, err := parsePort(portRaw)
		if err != nil {
			return 0, 0, false, err
		}
		return p, p, false, nil
	}

	if lo, err = parsePort(loRaw); err != nil {
		return 0, 0, true, err
	}
	if hi, err = parsePort(hiRaw); err != nil {
		return 0, 0, true, err
	}
	if hi < lo {
		return 0, 0, true, fmt.Errorf(
			"entry %q: reversed port range %d-%d (low bound must not exceed high bound)",
			entry, lo, hi)
	}
	if width := hi - lo + 1; width > maxSSHPortRange {
		return 0, 0, true, fmt.Errorf(
			"entry %q: port range spans %d ports, exceeding the %d-port limit "+
				"(each port binds its own listener)",
			entry, width, maxSSHPortRange)
	}
	return lo, hi, true, nil
}

// parseSSHUpstreams parses "port=host:port|role1,role2;port=host:port|role"
// into a map keyed by listening port.
//
// The entry separator is ';' (not ','), so role lists can use ','. The
// target-vs-role-list separator is '|' (not '='), so the port assignment
// `port=host:port` can use '='. The grammar is documented in the plan's Key
// Technical Decisions.
func parseSSHUpstreams(raw string) (map[int]SSHUpstream, error) {
	m := make(map[int]SSHUpstream)
	for entry := range strings.SplitSeq(raw, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		portRaw, rest, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("entry %q is missing '='", entry)
		}
		portRaw = strings.TrimSpace(portRaw)
		rest = strings.TrimSpace(rest)
		if portRaw == "" {
			return nil, fmt.Errorf("entry %q has empty port", entry)
		}

		lo, hi, isRange, err := parsePortSpec(entry, portRaw)
		if err != nil {
			return nil, err
		}

		targetRaw, rolesRaw, ok := strings.Cut(rest, "|")
		if !ok {
			return nil, fmt.Errorf("entry %q: role list missing (use 'port=host:port|role1,role2', or '|*' for every member)", entry)
		}
		// An optional third segment carries options.
		rolesRaw, optsRaw, hasOpts := strings.Cut(rolesRaw, "|")
		targetRaw = strings.TrimSpace(targetRaw)
		rolesRaw = strings.TrimSpace(rolesRaw)
		if targetRaw == "" {
			return nil, fmt.Errorf("entry %q: empty target", entry)
		}
		if rolesRaw == "" {
			return nil, fmt.Errorf("entry %q: empty role list", entry)
		}
		reconnect := false
		if hasOpts {
			for o := range strings.SplitSeq(optsRaw, ",") {
				switch strings.TrimSpace(o) {
				case "reconnect":
					reconnect = true
				default:
					return nil, fmt.Errorf("entry %q: unknown option %q (the only option is 'reconnect')", entry, strings.TrimSpace(o))
				}
			}
		}

		// We accept bare "host:port" — the SSH dialer doesn't care about
		// scheme. We still parse via url.URL so port validation lives in
		// one place; the SSH scheme tag stays informational.
		u, err := url.Parse("ssh://" + targetRaw)
		if err != nil {
			return nil, fmt.Errorf("entry %q: parse target: %v", entry, err)
		}
		if u.Host == "" {
			return nil, fmt.Errorf("entry %q: target missing host:port", entry)
		}
		if isRange {
			// The range form is port-preserving: inbound port N forwards to
			// host:N. An explicit target port would read as if every port in
			// the range funnels to that one port, which is the opposite of
			// what the range is for, so it is rejected rather than resolved
			// to one of the two possible meanings.
			if u.Port() != "" {
				return nil, fmt.Errorf(
					"entry %q: a port range derives the upstream port from the inbound port, "+
						"so the target must be a bare host (use %q, not %q)",
					entry, u.Hostname(), u.Host)
			}
		} else if u.Port() == "" {
			return nil, fmt.Errorf("entry %q: target missing port", entry)
		}

		// "*" on its own admits every signed-in member. It cannot be mixed
		// with role names: a list that is half wildcard would read as
		// gated and behave as open.
		anyMember := rolesRaw == "*"
		roles := make([]string, 0)
		if !anyMember {
			for r := range strings.SplitSeq(rolesRaw, ",") {
				r = strings.TrimSpace(r)
				if r == "" {
					return nil, fmt.Errorf("entry %q: empty role name", entry)
				}
				if r == "*" {
					return nil, fmt.Errorf("entry %q: '*' must be the whole role list, not one entry in it", entry)
				}
				if !roleNameRe.MatchString(r) {
					return nil, fmt.Errorf("entry %q: invalid role name %q (must match %s)", entry, r, roleNameRe.String())
				}
				roles = append(roles, r)
			}
			if len(roles) == 0 {
				return nil, fmt.Errorf("entry %q: empty role list", entry)
			}
		}

		// Expand the range here so nothing downstream needs to know ranges
		// exist: the server binds one listener per map entry either way.
		for port := lo; port <= hi; port++ {
			if _, exists := m[port]; exists {
				return nil, fmt.Errorf("entry %q: duplicate port %d", entry, port)
			}

			target := u
			if isRange {
				// Each entry gets its own *url.URL. Sharing one pointer
				// across the range would let a later mutation through any
				// single entry retarget every port in it.
				perPort, err := url.Parse(fmt.Sprintf("ssh://%s:%d", u.Hostname(), port))
				if err != nil {
					return nil, fmt.Errorf("entry %q: build target for port %d: %v", entry, port, err)
				}
				target = perPort
			}
			m[port] = SSHUpstream{Port: port, Target: target, AllowedRoles: roles, AnyMember: anyMember, Reconnect: reconnect}
		}
	}
	if len(m) == 0 {
		return nil, errors.New("no valid entries")
	}
	return m, nil
}

func getenvDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getenvDuration(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	if d, err := time.ParseDuration(v); err == nil {
		return d
	}
	// Allow bare seconds as a convenience.
	if n, err := strconv.Atoi(v); err == nil {
		return time.Duration(n) * time.Second
	}
	return fallback
}
