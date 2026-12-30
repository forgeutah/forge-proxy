package linkkeys

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
	"golang.org/x/sync/singleflight"

	"github.com/forgeutah/forge-proxy/internal/config"
)

// The three ways a session fails the human check. The proxy maps them to a
// trip through the check, a 403 and a 503.
var (
	// ErrCheckNeeded: the session has no decision to stand on and no
	// ticket to get one with. The member has to go through the check.
	ErrCheckNeeded = errors.New("linkkeys: human check needed")
	// ErrNotHuman: the RP domain was asked and does not vouch for this
	// account now.
	ErrNotHuman = errors.New("linkkeys: not vouched for as human")
	// ErrUnavailable: the RP server could not be asked. An earlier yes
	// that has run out is not used in its place.
	ErrUnavailable = errors.New("linkkeys: RP server unavailable")
)

// Gate answers, per request, whether a session's member is human right now.
type Gate struct {
	lk    *config.LinkKeys
	rp    RP
	store *Store
	now   func() time.Time

	// refreshes collapses concurrent renewals for one session into one
	// call to the RP server: a page load is many requests at once.
	refreshes singleflight.Group
}

// NewGate constructs a Gate. A nil now defaults to time.Now.
func NewGate(lk *config.LinkKeys, rp RP, store *Store, now func() time.Time) *Gate {
	if now == nil {
		now = time.Now
	}
	return &Gate{lk: lk, rp: rp, store: store, now: now}
}

// Check returns nil when the session holds a human decision that has not run
// out, renewing it with the session's ticket first if it has. Otherwise it
// returns ErrCheckNeeded, ErrNotHuman or ErrUnavailable; anything else is an
// internal failure and must also deny.
//
// A decision is good for at most five minutes and a ticket for a day, so a
// session lasts as a human for no longer than its ticket, however long the
// Slack session behind it runs.
func (g *Gate) Check(ctx context.Context, sessionID string, userID int64) error {
	d, err := g.store.decisionOf(ctx, sessionID, userID)
	if errors.Is(err, errNoDecision) {
		return ErrCheckNeeded
	}
	if err != nil {
		return err
	}
	now := g.now()
	if now.Before(d.HumanUntil) {
		return nil
	}
	if !now.Before(d.TicketExpires) {
		if err := g.store.dropDecision(ctx, sessionID); err != nil {
			slog.Error("linkkeys: dropping an expired ticket", "error", err.Error())
		}
		return ErrCheckNeeded
	}
	_, err, _ = g.refreshes.Do(sessionID, func() (any, error) {
		// The waiters share this call, so it must not die with the first
		// request's context.
		return nil, g.refresh(context.WithoutCancel(ctx), sessionID, d)
	})
	return err
}

// refresh renews a session's decision with its ticket.
func (g *Gate) refresh(ctx context.Context, sessionID string, d *decision) error {
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()

	ticket, err := api.DecodeHumanRefreshTicket(d.Ticket)
	if err != nil {
		return fmt.Errorf("linkkeys: stored ticket: %w", err)
	}
	now := g.now()
	if !ticketFits(ticket, appRef(g.lk), d.LKUserID, d.Domain, "", now) {
		// Not a ticket this proxy can use (the application account was
		// changed, say). Only a new check gets a new one.
		if err := g.store.dropDecision(ctx, sessionID); err != nil {
			slog.Error("linkkeys: dropping an unusable ticket", "error", err.Error())
		}
		return ErrCheckNeeded
	}

	claim, err := g.rp.RefreshHuman(ctx, ticket)
	if err != nil {
		if refused(err) {
			return g.deny(ctx, sessionID)
		}
		slog.Warn("linkkeys: refresh-human failed", "error", err.Error())
		return ErrUnavailable
	}
	until, err := humanUntil(ctx, g.rp, g.lk.RPDomain, d.Domain, d.LKUserID, claim, now)
	if errors.Is(err, errDenied) {
		return g.deny(ctx, sessionID)
	}
	if err != nil {
		slog.Warn("linkkeys: checking a refreshed decision failed", "error", err.Error())
		return ErrUnavailable
	}
	if d.TicketExpires.Before(until) {
		until = d.TicketExpires
	}
	if err := g.store.setHumanUntil(ctx, sessionID, until); err != nil {
		return err
	}
	return nil
}

// deny records a refusal. The ticket is kept: the refusal may be an
// exclusion that the RP domain's operators lift again, and then the next
// request renews without another trip through the check.
func (g *Gate) deny(ctx context.Context, sessionID string) error {
	if err := g.store.setHumanUntil(ctx, sessionID, time.Time{}); err != nil {
		slog.Error("linkkeys: recording a refusal", "error", err.Error())
	}
	return ErrNotHuman
}
