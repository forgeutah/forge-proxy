package linkkeys

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	regularrp "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go"
	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"

	"github.com/forgeutah/forge-proxy/internal/config"
)

// RP is the part of the LinkKeys Rp service the proxy uses. *api.RpClient is
// the real one.
type RP interface {
	SignRequest(ctx context.Context, req api.RpSignRequest) (api.RpSignResponse, error)
	DecryptToken(ctx context.Context, req api.RpDecryptRequest) (api.RpDecryptResponse, error)
	VerifyAssertion(ctx context.Context, req api.RpVerifyRequest) (api.RpVerifyResponse, error)
	UserinfoFetch(ctx context.Context, req api.RpUserInfoRequest) (api.UserInfo, error)
	RefreshHuman(ctx context.Context, req api.HumanRefreshTicket) (api.Claim, error)
	VerifyClaims(ctx context.Context, req api.RpVerifyClaimsRequest) (api.RpVerifyClaimsResponse, error)
}

var _ RP = (*api.RpClient)(nil)

// NewRP builds the client for the configured RP server. Each call opens its
// own connection, on which the server must prove one of the domain's signing
// keys before the request, API key included, is sent.
//
// Which keys are the domain's comes from LINKKEYS_RP_FINGERPRINTS when it is
// set, and otherwise from the domain's _linkkeys TXT record, read through
// dns (nil for the system resolver) and re-read as it ages.
func NewRP(lk *config.LinkKeys, dns TXTResolver) (RP, error) {
	if len(lk.RPFingerprints) == 0 {
		if dns == nil {
			dns = net.DefaultResolver
		}
		return api.NewRpClient(&dnsPinned{lk: lk, dns: dns, now: time.Now}), nil
	}
	transport, err := regularrp.NewPinnedRpcTransport(regularrp.PinnedRpcTransportOptions{
		Domain:       lk.RPDomain,
		TCPAddress:   lk.RPAddr,
		Fingerprints: lk.RPFingerprints,
		APIKey:       lk.RPAPIKey,
	})
	if err != nil {
		return nil, fmt.Errorf("linkkeys: RP transport: %w", err)
	}
	return api.NewRpClient(transport), nil
}

// claimIsHuman is the claim type of a human decision.
const claimIsHuman = "is_human"

// maxDecision caps how long one decision is used, whatever expiry it
// carries. The RP domain issues them for five minutes; a change to its
// graph takes effect here within that.
const maxDecision = 5 * time.Minute

// errDenied is a decision that is missing or does not hold: the answer is
// no. Any other error from the checks below means the RP server could not
// be asked, and the answer is unknown.
var errDenied = errors.New("linkkeys: no valid human decision")

// refused reports whether err is the RP server saying no, as opposed to the
// RP server failing or being out of reach.
func refused(err error) bool {
	var app *api.RPCApplicationError[api.RpError]
	if !errors.As(err, &app) {
		return false
	}
	switch app.Value.Code {
	case api.RpErrorCodeUpstreamFailed, api.RpErrorCodeInternal:
		return false
	}
	return true
}

// humanUntil checks one is_human claim about id@home and returns when the
// decision it carries stops counting. The claim must say true, carry an
// expiry in the future, and bear a valid signature of the RP domain: the
// home domain calling its own user human is not enough. The RP server
// verifies the signatures; this applies the policy to its answer.
func humanUntil(ctx context.Context, rp RP, rpDomain, home, id string, c api.Claim, now time.Time) (time.Time, error) {
	if c.UserId != id || c.ClaimType != claimIsHuman || string(c.ClaimValue) != "true" || c.ExpiresAt == nil {
		return time.Time{}, errDenied
	}
	resp, err := rp.VerifyClaims(ctx, api.RpVerifyClaimsRequest{
		SubjectDomain: home,
		UserId:        id,
		Claims:        []api.Claim{c},
	})
	if err != nil {
		if refused(err) {
			return time.Time{}, errDenied
		}
		return time.Time{}, fmt.Errorf("linkkeys: verify-claims: %w", err)
	}
	// One claim in, one check out, about that claim.
	if len(resp.Checks) != 1 || resp.Checks[0].ClaimId != c.ClaimId || resp.Checks[0].ClaimType != c.ClaimType {
		return time.Time{}, errors.New("linkkeys: verify-claims answered about another claim")
	}
	if !regularrp.VerifiedBy(resp.Checks[0], rpDomain) || !now.Before(*c.ExpiresAt) {
		return time.Time{}, errDenied
	}
	if limit := now.Add(maxDecision); limit.Before(*c.ExpiresAt) {
		return limit, nil
	}
	return *c.ExpiresAt, nil
}

// subject is how a refresh ticket names an account.
func subject(id, home string) string { return id + "@" + home }

// ticketFits reports whether a refresh ticket was granted to this
// application, for this account, and still runs. nonce, when not empty, is
// the login the ticket must have come from.
func ticketFits(t api.HumanRefreshTicket, app api.ApplicationRef, id, home, nonce string, now time.Time) bool {
	g := t.Grant
	return g.Application == app &&
		g.Subject == subject(id, home) &&
		(nonce == "" || g.Nonce == nonce) &&
		now.Before(g.ExpiresAt)
}

func appRef(lk *config.LinkKeys) api.ApplicationRef {
	return api.ApplicationRef{SubjectUserId: lk.AppAccountID, SubjectDomain: lk.RPDomain, ApplicationId: lk.AppID}
}
