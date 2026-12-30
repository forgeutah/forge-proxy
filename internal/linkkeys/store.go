package linkkeys

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/forgeutah/forge-proxy/internal/db"
)

// ErrNotLinked is returned when a member has linked no LinkKeys account.
var ErrNotLinked = errors.New("linkkeys: no linked account")

// ErrLinkConflict is returned by Link when it would give a member a second
// account, or an account a second member.
var ErrLinkConflict = errors.New("linkkeys: conflicting link")

// errNoPending is returned when a handle names no check in the stage asked
// for: never started, expired, already taken, or its session is gone.
var errNoPending = errors.New("linkkeys: no pending check")

// errNoDecision is returned when a session holds no human decision for the
// account its member has linked.
var errNoDecision = errors.New("linkkeys: session holds no decision")

// Identity is a member's linked LinkKeys account.
type Identity struct {
	UserID    int64
	LKUserID  string
	Domain    string
	CreatedAt time.Time
}

// String is the account's permanent name, UUID@domain.
func (i Identity) String() string { return subject(i.LKUserID, i.Domain) }

// pending is a human check in flight. The fields after ExpiresAt are set
// once the callback has verified it.
type pending struct {
	Handle string
	// Login is set for a sign-in, which has no session yet; SessionID is
	// then empty. Otherwise the check belongs to SessionID.
	Login      bool
	SessionID  string
	Nonce      string
	HomeDomain string
	APIBase    string
	ReturnTo   string
	ExpiresAt  time.Time

	result
}

// result is what a verified callback established.
type result struct {
	LKUserID    string
	DisplayName string
	// Email is the address the home domain verified, for a sign-in. Empty
	// when it verified none, and always for a human check.
	Email         string
	HumanUntil    time.Time
	Ticket        []byte
	TicketExpires time.Time
}

// decision is the human decision a session holds.
type decision struct {
	LKUserID      string
	Domain        string
	HumanUntil    time.Time
	Ticket        []byte
	TicketExpires time.Time
}

const (
	stageStarted  = 0
	stageReceived = 1
	stageVerified = 2
)

// Store owns the linkkeys_* tables. Safe for concurrent use.
type Store struct {
	db  *db.DB
	now func() time.Time
}

// NewStore constructs a Store. A nil now defaults to time.Now.
func NewStore(database *db.DB, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{db: database, now: now}
}

// ---- identities -----------------------------------------------------------

// IdentityOf returns the account a member has linked, or ErrNotLinked.
func (s *Store) IdentityOf(ctx context.Context, userID int64) (*Identity, error) {
	id := Identity{UserID: userID}
	var created int64
	err := s.db.Reader.QueryRowContext(ctx,
		`SELECT lk_user_id, lk_domain, created_at FROM linkkeys_identities WHERE user_id = ?`,
		userID).Scan(&id.LKUserID, &id.Domain, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotLinked
	}
	if err != nil {
		return nil, fmt.Errorf("linkkeys: select identity: %w", err)
	}
	id.CreatedAt = time.Unix(created, 0).UTC()
	return &id, nil
}

// Link records that an account is a member's. It is a no-op when exactly
// that link exists, and ErrLinkConflict when the member has another account
// or the account another member; the existing link stays as it is.
func (s *Store) Link(ctx context.Context, userID int64, lkUserID, domain string) error {
	return s.db.WithWriteTx(ctx, func(tx db.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT user_id, lk_user_id, lk_domain FROM linkkeys_identities
			 WHERE user_id = ? OR (lk_domain = ? AND lk_user_id = ?)`,
			userID, domain, lkUserID)
		if err != nil {
			return fmt.Errorf("linkkeys: select identity: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var (
				owner   int64
				id, dom string
			)
			if err := rows.Scan(&owner, &id, &dom); err != nil {
				return fmt.Errorf("linkkeys: scan identity: %w", err)
			}
			if owner == userID && id == lkUserID && dom == domain {
				return nil
			}
			return ErrLinkConflict
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("linkkeys: select identity: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO linkkeys_identities (user_id, lk_user_id, lk_domain, created_at) VALUES (?, ?, ?, ?)`,
			userID, lkUserID, domain, s.now().Unix()); err != nil {
			return fmt.Errorf("linkkeys: insert identity: %w", err)
		}
		return nil
	})
}

// Unlink removes a member's link, and with it every decision their sessions
// hold. Returns ErrNotLinked when there was none. This is an operator's
// tool: a member who could unlink could borrow someone else's account.
func (s *Store) Unlink(ctx context.Context, userID int64) error {
	return s.db.WithWriteTx(ctx, func(tx db.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM linkkeys_identities WHERE user_id = ?`, userID)
		if err != nil {
			return fmt.Errorf("linkkeys: delete identity: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotLinked
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM linkkeys_human WHERE session_id IN (SELECT id FROM sessions WHERE user_id = ?)`,
			userID); err != nil {
			return fmt.Errorf("linkkeys: delete decisions: %w", err)
		}
		return nil
	})
}

// ---- pending checks -------------------------------------------------------

// Start records a check in flight. It also drops the ones that have run out,
// which keeps the table to the last few minutes.
func (s *Store) start(ctx context.Context, p pending) error {
	return s.db.WithWriteTx(ctx, func(tx db.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM linkkeys_pending WHERE expires_at < ?`, s.now().Unix()); err != nil {
			return fmt.Errorf("linkkeys: prune pending: %w", err)
		}
		mode, sessionID := 0, sql.NullString{String: p.SessionID, Valid: true}
		if p.Login {
			mode, sessionID = 1, sql.NullString{}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO linkkeys_pending (handle, mode, session_id, stage, nonce, home_domain, api_base, return_to, expires_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			p.Handle, mode, sessionID, stageStarted, p.Nonce, p.HomeDomain, p.APIBase, p.ReturnTo, p.ExpiresAt.Unix()); err != nil {
			return fmt.Errorf("linkkeys: insert pending: %w", err)
		}
		return nil
	})
}

// receive records the token the home domain sent back for a started
// round-trip. It happens once: a second call with the same handle gets
// errNoPending, whatever token it brings, so the first one to arrive is the
// one that is checked.
func (s *Store) receive(ctx context.Context, handle, token string) error {
	return s.db.WithWriteTx(ctx, func(tx db.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE linkkeys_pending SET stage = ?, token = ? WHERE handle = ? AND stage = ? AND expires_at >= ?`,
			stageReceived, token, handle, stageStarted, s.now().Unix())
		if err != nil {
			return fmt.Errorf("linkkeys: receive pending: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errNoPending
		}
		return nil
	})
}

// received returns a round-trip whose token has arrived and has not been
// checked yet, with the token.
func (s *Store) received(ctx context.Context, handle string) (*pending, string, error) {
	p := pending{Handle: handle}
	var (
		expires   int64
		mode      int
		sessionID sql.NullString
		token     string
	)
	err := s.db.Reader.QueryRowContext(ctx,
		`SELECT mode, session_id, nonce, home_domain, api_base, return_to, expires_at, token
		 FROM linkkeys_pending WHERE handle = ? AND stage = ? AND expires_at >= ?`,
		handle, stageReceived, s.now().Unix()).Scan(
		&mode, &sessionID, &p.Nonce, &p.HomeDomain, &p.APIBase, &p.ReturnTo, &expires, &token)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", errNoPending
	}
	if err != nil {
		return nil, "", fmt.Errorf("linkkeys: select pending: %w", err)
	}
	p.Login, p.SessionID = mode == 1, sessionID.String
	p.ExpiresAt = time.Unix(expires, 0).UTC()
	return &p, token, nil
}

// verified stores what checking a received token established, and drops the
// token.
func (s *Store) verified(ctx context.Context, handle string, r result) error {
	return s.db.WithWriteTx(ctx, func(tx db.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE linkkeys_pending
			 SET stage = ?, token = NULL, lk_user_id = ?, display_name = ?, email = ?, human_until = ?, ticket = ?, ticket_expires_at = ?
			 WHERE handle = ? AND stage = ?`,
			stageVerified, r.LKUserID, r.DisplayName, r.Email, r.HumanUntil.Unix(), r.Ticket, r.TicketExpires.Unix(),
			handle, stageReceived)
		if err != nil {
			return fmt.Errorf("linkkeys: update pending: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errNoPending
		}
		return nil
	})
}

// verifiedFor returns a verified human check, only to the session that
// started it. A sign-in is never returned: it has no session to match.
func (s *Store) verifiedFor(ctx context.Context, handle, sessionID string) (*pending, error) {
	return s.verifiedRow(ctx, handle, `mode = 0 AND session_id = ?`, sessionID)
}

// verifiedLogin returns a verified sign-in. The handle is the whole claim to
// it: it was set, HttpOnly, in the browser that started the sign-in.
func (s *Store) verifiedLogin(ctx context.Context, handle string) (*pending, error) {
	return s.verifiedRow(ctx, handle, `mode = 1 AND ? = ''`, "")
}

func (s *Store) verifiedRow(ctx context.Context, handle, where, arg string) (*pending, error) {
	p := pending{Handle: handle}
	var (
		expires, until, ticketExpires int64
		mode                          int
		sessionID                     sql.NullString
	)
	err := s.db.Reader.QueryRowContext(ctx,
		`SELECT mode, session_id, nonce, home_domain, api_base, return_to, expires_at,
		        lk_user_id, display_name, email, human_until, ticket, ticket_expires_at
		 FROM linkkeys_pending
		 WHERE handle = ? AND `+where+` AND stage = ? AND expires_at >= ?`,
		handle, arg, stageVerified, s.now().Unix()).Scan(
		&mode, &sessionID, &p.Nonce, &p.HomeDomain, &p.APIBase, &p.ReturnTo, &expires,
		&p.LKUserID, &p.DisplayName, &p.Email, &until, &p.Ticket, &ticketExpires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNoPending
	}
	if err != nil {
		return nil, fmt.Errorf("linkkeys: select pending: %w", err)
	}
	p.Login, p.SessionID = mode == 1, sessionID.String
	p.ExpiresAt = time.Unix(expires, 0).UTC()
	p.HumanUntil = time.Unix(until, 0).UTC()
	p.TicketExpires = time.Unix(ticketExpires, 0).UTC()
	return &p, nil
}

func (s *Store) dropPending(ctx context.Context, handle string) error {
	return s.db.WithWriteTx(ctx, func(tx db.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM linkkeys_pending WHERE handle = ?`, handle)
		return err
	})
}

// settle ends a verified check: the session now holds its decision, and the
// check is gone. With link set, the account is first linked to the member
// (ErrLinkConflict leaves everything as it was, the check included). For a
// sign-in, p.SessionID is the session just made for it.
func (s *Store) settle(ctx context.Context, p *pending, userID int64, link bool) error {
	if link {
		if err := s.Link(ctx, userID, p.LKUserID, p.HomeDomain); err != nil {
			return err
		}
	}
	return s.db.WithWriteTx(ctx, func(tx db.Tx) error {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM linkkeys_pending WHERE handle = ? AND stage = ?`,
			p.Handle, stageVerified)
		if err != nil {
			return fmt.Errorf("linkkeys: delete pending: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errNoPending
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO linkkeys_human (session_id, lk_user_id, lk_domain, human_until, ticket, ticket_expires_at)
			 VALUES (?, ?, ?, ?, ?, ?)
			 ON CONFLICT (session_id) DO UPDATE SET
			   lk_user_id = excluded.lk_user_id, lk_domain = excluded.lk_domain,
			   human_until = excluded.human_until, ticket = excluded.ticket,
			   ticket_expires_at = excluded.ticket_expires_at`,
			p.SessionID, p.LKUserID, p.HomeDomain, p.HumanUntil.Unix(), p.Ticket, p.TicketExpires.Unix()); err != nil {
			return fmt.Errorf("linkkeys: insert decision: %w", err)
		}
		return nil
	})
}

// ---- decisions ------------------------------------------------------------

// decisionOf returns the decision a session holds, provided it is about the
// account the member has linked. A decision about any other account, left
// from before an operator changed the link, does not count: errNoDecision.
func (s *Store) decisionOf(ctx context.Context, sessionID string, userID int64) (*decision, error) {
	var d decision
	var until, ticketExpires int64
	err := s.db.Reader.QueryRowContext(ctx,
		`SELECT h.lk_user_id, h.lk_domain, h.human_until, h.ticket, h.ticket_expires_at
		 FROM linkkeys_human h
		 JOIN linkkeys_identities i ON i.lk_user_id = h.lk_user_id AND i.lk_domain = h.lk_domain
		 WHERE h.session_id = ? AND i.user_id = ?`,
		sessionID, userID).Scan(&d.LKUserID, &d.Domain, &until, &d.Ticket, &ticketExpires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNoDecision
	}
	if err != nil {
		return nil, fmt.Errorf("linkkeys: select decision: %w", err)
	}
	d.HumanUntil = time.Unix(until, 0).UTC()
	d.TicketExpires = time.Unix(ticketExpires, 0).UTC()
	return &d, nil
}

// setHumanUntil moves a session's decision expiry. The zero time ends the
// decision and keeps the ticket, for a refusal that may yet be reversed.
func (s *Store) setHumanUntil(ctx context.Context, sessionID string, until time.Time) error {
	var unix int64
	if !until.IsZero() {
		unix = until.Unix()
	}
	return s.db.WithWriteTx(ctx, func(tx db.Tx) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE linkkeys_human SET human_until = ? WHERE session_id = ?`, unix, sessionID)
		if err != nil {
			return fmt.Errorf("linkkeys: update decision: %w", err)
		}
		return nil
	})
}

// dropDecision discards a session's decision and ticket.
func (s *Store) dropDecision(ctx context.Context, sessionID string) error {
	return s.db.WithWriteTx(ctx, func(tx db.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM linkkeys_human WHERE session_id = ?`, sessionID)
		if err != nil {
			return fmt.Errorf("linkkeys: delete decision: %w", err)
		}
		return nil
	})
}

// ownerOf returns the member an account is linked to, or ErrNotLinked.
func (s *Store) ownerOf(ctx context.Context, lkUserID, domain string) (int64, error) {
	var userID int64
	err := s.db.Reader.QueryRowContext(ctx,
		`SELECT user_id FROM linkkeys_identities WHERE lk_domain = ? AND lk_user_id = ?`,
		domain, lkUserID).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotLinked
	}
	if err != nil {
		return 0, fmt.Errorf("linkkeys: select identity: %w", err)
	}
	return userID, nil
}
