package sshproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// This file is the forwarder's second mode, for an upstream configured
// with the "reconnect" option.
//
// The default mode (forward.go) ties the member's connection to one
// upstream connection: when the upstream goes, the member is disconnected.
// That is right for a shell, where the session's state died with it.
//
// An application behind the bastion (forge-bbs) is different. It restarts
// on every deploy, and a member who was only reading chat should not have
// to reconnect by hand. Here the member's SSH connection ends at the proxy
// and outlives the upstream one: when the upstream drops, the proxy keeps
// the member's channel open, dials the upstream again, and starts the
// session over with the same terminal. The member sees the application
// redraw from its first screen; what they were typing is lost.
//
// Contract with the upstream — a session is started again when either:
//
//   - its channel closes with no exit-status and no exit-signal (the
//     upstream crashed, was killed, or the network dropped), or
//   - it ends with exit-status 75 (RestartExitStatus): the upstream saying
//     "I am restarting; bring this member back".
//
// Any other exit status is the member leaving, and ends their session.
//
// Only interactive sessions are started again: those that asked for a
// terminal. Running a non-interactive command a second time could repeat
// its side effects.

// RestartExitStatus is the exit status an upstream ends a session with to
// ask the proxy to reconnect it. 75 is EX_TEMPFAIL in sysexits.h.
const RestartExitStatus = 75

// How long, and how often, the proxy tries to reach an upstream that
// dropped. Variables so tests can shorten them.
var (
	reconnectWindow   = 2 * time.Minute
	reconnectInterval = time.Second
)

// Shown to the member, in their terminal, around a reconnect. Each starts
// by undoing what a full-screen application leaves behind when it dies
// without cleaning up: the alternate screen, mouse reporting, a hidden
// cursor.
const (
	termReset          = "\x1b[?1049l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?25h\x1b[0m"
	noticeReconnecting = termReset + "\r\n[forge-proxy] The connection to the app dropped. Reconnecting...\r\n"
	noticeGaveUp       = termReset + "\r\n[forge-proxy] Could not reconnect. Try again in a few minutes.\r\n"
)

// errLinkClosed is returned by redial once the member's connection is gone.
var errLinkClosed = errors.New("sshproxy: upstream link closed")

// upstreamLink is the replaceable upstream connection behind one member
// connection. Every session channel of that member shares it.
type upstreamLink struct {
	dial func(ctx context.Context) (*ssh.Client, error)

	// dialMu serialises redials, so several sessions that notice the same
	// drop produce one new connection. mu guards the fields and is never
	// held across a dial.
	dialMu sync.Mutex
	mu     sync.Mutex
	client *ssh.Client
	closed bool
}

func (l *upstreamLink) current() *ssh.Client {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.client
}

// redial replaces dead with a new connection, retrying every
// reconnectInterval until ctx ends. If another caller already replaced
// dead, it returns that connection.
func (l *upstreamLink) redial(ctx context.Context, dead *ssh.Client) (*ssh.Client, error) {
	l.dialMu.Lock()
	defer l.dialMu.Unlock()

	l.mu.Lock()
	cur, closed := l.client, l.closed
	l.mu.Unlock()
	if closed {
		return nil, errLinkClosed
	}
	if cur != dead {
		return cur, nil
	}
	// An upstream that asked for a restart may still hold its end open.
	_ = dead.Close()

	for {
		// Wait before every attempt, the first included: the upstream
		// has only just gone.
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(reconnectInterval):
		}
		c, err := l.dial(ctx)
		if err != nil {
			continue
		}
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			_ = c.Close()
			return nil, errLinkClosed
		}
		l.client = c
		l.mu.Unlock()
		return c, nil
	}
}

func (l *upstreamLink) close() {
	l.mu.Lock()
	l.closed = true
	c := l.client
	l.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

// handleResumable is Handle's body for an upstream with Reconnect set.
// first is the already-established upstream connection.
func (f *ChannelForwarder) handleResumable(ctx context.Context, ac *AuthenticatedConn, first *ssh.Client) error {
	link := &upstreamLink{
		client: first,
		dial: func(ctx context.Context) (*ssh.Client, error) {
			return f.dialUpstream(ctx, ac)
		},
	}

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()
	go func() {
		<-sessCtx.Done()
		link.close()
		_ = ac.ServerConn.Close()
	}()

	// Global requests from the member (keepalives, mostly). The loop must
	// keep reading for as long as the member is connected, upstream or no
	// upstream: an unread request stalls their whole connection.
	var wg sync.WaitGroup
	wg.Go(func() {
		for r := range ac.Reqs {
			switch r.Type {
			case "tcpip-forward", "cancel-tcpip-forward":
				f.logger.Info("ssh_reverse_forward_declined", "direction", "client→upstream", "type", r.Type)
				if r.WantReply {
					_ = r.Reply(false, nil)
				}
				continue
			}
			ok, payload, err := link.current().SendRequest(r.Type, r.WantReply, r.Payload)
			if r.WantReply {
				if err != nil {
					_ = r.Reply(false, nil)
				} else {
					_ = r.Reply(ok, payload)
				}
			}
		}
	})

	var chanWG sync.WaitGroup
	chanDone := make(chan struct{})
	go func() {
		defer close(chanDone)
		for newCh := range ac.Chans {
			f.handleResumableChannel(sessCtx, newCh, link, ac, &chanWG)
		}
	}()

	select {
	case <-sessCtx.Done():
	case err := <-clientWait(ac.ServerConn):
		if err != nil && !errors.Is(err, io.EOF) {
			f.logger.Info("ssh_client_wait_returned", "user_id", ac.User.ID, "error", err.Error())
		}
		sessCancel()
	}
	<-chanDone
	chanWG.Wait()
	wg.Wait()
	return nil
}

// handleResumableChannel accepts one channel from the member. Only
// sessions: a port forward has no meaning to an application upstream, and
// could not be carried across a reconnect.
func (f *ChannelForwarder) handleResumableChannel(ctx context.Context, newCh ssh.NewChannel, link *upstreamLink, ac *AuthenticatedConn, chanWG *sync.WaitGroup) {
	if t := newCh.ChannelType(); t != "session" {
		f.logger.Info("ssh_channel_type_rejected", "type", t)
		_ = newCh.Reject(ssh.Prohibited, "only sessions are supported on this port")
		return
	}

	client := link.current()
	upChan, upReqs, err := client.OpenChannel("session", nil)
	if err != nil {
		var openErr *ssh.OpenChannelError
		if errors.As(err, &openErr) {
			_ = newCh.Reject(openErr.Reason, openErr.Message)
		} else {
			f.logger.Warn("ssh_upstream_channel_open_failed", "type", "session", "error", err.Error())
			_ = newCh.Reject(ssh.ConnectionFailed, "upstream rejected channel")
		}
		return
	}

	clientChan, clientReqs, err := newCh.Accept()
	if err != nil {
		_ = upChan.Close()
		f.logger.Warn("ssh_client_channel_accept_failed", "error", err.Error())
		return
	}

	s := &resumableSession{
		f:          f,
		ac:         ac,
		link:       link,
		clientChan: clientChan,
		up:         upChan,
	}
	chanWG.Go(func() {
		s.run(ctx, clientReqs, client, upChan, upReqs)
	})
}

// startRequest is the request that started the session's program: shell,
// exec or subsystem.
type startRequest struct {
	typ     string
	payload []byte
}

// ptyRequest and windowChange are the wire forms of pty-req and
// window-change (RFC 4254 §6.2, §6.7).
type ptyRequest struct {
	Term     string
	Columns  uint32
	Rows     uint32
	WidthPx  uint32
	HeightPx uint32
	Modes    string
}

type windowChange struct {
	Columns  uint32
	Rows     uint32
	WidthPx  uint32
	HeightPx uint32
}

// resumableSession is one member session channel and whichever upstream
// channel currently serves it.
type resumableSession struct {
	f          *ChannelForwarder
	ac         *AuthenticatedConn
	link       *upstreamLink
	clientChan ssh.Channel

	// mu guards everything below. The request loop holds it across
	// forward-and-reply, so taking it before closing the member's channel
	// cannot cut a reply off mid-flight (the same guarantee proxyChannel's
	// replying mutex gives).
	mu sync.Mutex
	// up is the upstream channel, nil while reconnecting.
	up ssh.Channel
	// gone is set once the member has closed their channel or connection.
	gone bool
	// What it takes to start the session again, recorded as it goes by.
	envs  [][]byte
	pty   *ptyRequest
	start *startRequest
}

// run proxies the session until the member leaves, the upstream ends it
// for good, or a reconnect fails.
func (s *resumableSession) run(ctx context.Context, clientReqs <-chan *ssh.Request, client *ssh.Client, upChan ssh.Channel, upReqs <-chan *ssh.Request) {
	clientClosed := make(chan struct{})
	finished := make(chan struct{})
	var loops sync.WaitGroup

	// Member → upstream: requests, for the life of the member's channel.
	loops.Go(func() {
		defer close(clientClosed)
		for r := range clientReqs {
			s.handleClientRequest(r)
		}
	})

	// Member → upstream: input. Input typed while reconnecting is dropped.
	loops.Go(func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := s.clientChan.Read(buf)
			if n > 0 {
				s.mu.Lock()
				up := s.up
				s.mu.Unlock()
				if up != nil {
					_, _ = up.Write(buf[:n])
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					s.mu.Lock()
					if s.up != nil {
						_ = s.up.CloseWrite()
					}
					s.mu.Unlock()
				}
				return
			}
		}
	})

	// When the member leaves, end the upstream side too, and make sure no
	// reconnect starts on their behalf.
	loops.Go(func() {
		select {
		case <-clientClosed:
		case <-ctx.Done():
		case <-finished:
			return
		}
		s.mu.Lock()
		s.gone = true
		if s.up != nil {
			_ = s.up.Close()
		}
		s.mu.Unlock()
	})

	for {
		sawExit, restart := s.attach(upChan, upReqs)

		s.mu.Lock()
		s.up = nil
		gone := s.gone
		resumable := s.pty != nil && s.start != nil
		s.mu.Unlock()
		_ = upChan.Close()

		ended := sawExit && !restart
		if gone || ctx.Err() != nil || ended || !resumable {
			break
		}

		s.f.logger.Info("ssh_upstream_reconnecting",
			"user_id", s.ac.User.ID, "email", s.ac.User.Email,
			"port", s.ac.Port, "target", s.ac.Target.Target.Host,
			"requested_by_upstream", restart)
		_, _ = s.clientChan.Write([]byte(noticeReconnecting))

		var err error
		client, upChan, upReqs, err = s.reattach(ctx, client)
		if err != nil {
			s.f.logger.Warn("ssh_upstream_reconnect_gave_up",
				"user_id", s.ac.User.ID, "port", s.ac.Port,
				"target", s.ac.Target.Target.Host, "error", err.Error())
			if !errors.Is(err, errLinkClosed) && ctx.Err() == nil {
				_, _ = s.clientChan.Write([]byte(noticeGaveUp))
				// So the member's ssh exits non-zero, not "closed
				// without exit status".
				_, _ = s.clientChan.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
			}
			break
		}
		s.f.logger.Info("ssh_upstream_reconnected",
			"user_id", s.ac.User.ID, "port", s.ac.Port, "target", s.ac.Target.Target.Host)
	}

	s.mu.Lock()
	_ = s.clientChan.Close()
	s.mu.Unlock()
	close(finished)
	loops.Wait()
}

// attach relays one upstream channel to the member until that channel
// closes. sawExit reports that the upstream ended the session itself;
// restart that it did so asking to be reconnected.
func (s *resumableSession) attach(upChan ssh.Channel, upReqs <-chan *ssh.Request) (sawExit, restart bool) {
	var copies sync.WaitGroup
	copies.Go(func() { _, _ = io.Copy(s.clientChan, upChan) })
	copies.Go(func() { _, _ = io.Copy(s.clientChan.Stderr(), upChan.Stderr()) })

	for r := range upReqs {
		switch r.Type {
		case "exit-status":
			sawExit = true
			if len(r.Payload) == 4 && binary.BigEndian.Uint32(r.Payload) == RestartExitStatus {
				// For the proxy, not the member: their session goes on.
				restart = true
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
				continue
			}
		case "exit-signal":
			sawExit = true
		}
		ok, err := s.clientChan.SendRequest(r.Type, r.WantReply, r.Payload)
		if err != nil {
			s.f.logger.Warn("ssh_chan_req_forward_to_client_failed", "type", r.Type, "error", err.Error())
		}
		if r.WantReply {
			_ = r.Reply(ok, nil)
		}
	}
	// The channel is closed; drain what it had already written.
	copies.Wait()
	return sawExit, restart
}

// handleClientRequest forwards one request from the member and records
// what a reconnect will need to replay.
func (s *resumableSession) handleClientRequest(r *ssh.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if r.Type == "auth-agent-req@openssh.com" {
		s.f.logger.Info("ssh_agent_forwarding_declined")
		if r.WantReply {
			_ = r.Reply(false, nil)
		}
		return
	}

	switch r.Type {
	case "env":
		s.envs = append(s.envs, append([]byte(nil), r.Payload...))
	case "pty-req":
		var p ptyRequest
		if err := ssh.Unmarshal(r.Payload, &p); err == nil {
			s.pty = &p
		}
	case "window-change":
		var w windowChange
		if err := ssh.Unmarshal(r.Payload, &w); err == nil && s.pty != nil {
			s.pty.Columns, s.pty.Rows = w.Columns, w.Rows
			s.pty.WidthPx, s.pty.HeightPx = w.WidthPx, w.HeightPx
		}
	case "shell", "exec", "subsystem":
		s.start = &startRequest{typ: r.Type, payload: append([]byte(nil), r.Payload...)}
	}

	if s.up == nil {
		// Reconnecting. What matters has been recorded and will be
		// replayed; nothing can answer this one now.
		if r.WantReply {
			_ = r.Reply(false, nil)
		}
		return
	}
	ok, _ := s.up.SendRequest(r.Type, r.WantReply, r.Payload)
	if r.WantReply {
		_ = r.Reply(ok, nil)
	}
}

// reattach gets a live upstream connection, opens a session on it and
// replays the member's environment, terminal and start request. It keeps
// trying for reconnectWindow.
func (s *resumableSession) reattach(ctx context.Context, dead *ssh.Client) (*ssh.Client, ssh.Channel, <-chan *ssh.Request, error) {
	ctx, cancel := context.WithTimeout(ctx, reconnectWindow)
	defer cancel()

	for {
		client, err := s.link.redial(ctx, dead)
		if err != nil {
			return nil, nil, nil, err
		}
		upChan, upReqs, err := s.startOn(client)
		if err != nil {
			// The upstream answered and then failed: likely caught
			// mid-restart. Treat this connection as dead and go again.
			s.f.logger.Info("ssh_upstream_reconnect_retry",
				"user_id", s.ac.User.ID, "port", s.ac.Port, "error", err.Error())
			dead = client
			continue
		}

		s.mu.Lock()
		if s.gone {
			s.mu.Unlock()
			_ = upChan.Close()
			return nil, nil, nil, errLinkClosed
		}
		s.up = upChan
		s.mu.Unlock()
		return client, upChan, upReqs, nil
	}
}

// startOn opens a session channel on client and replays the recorded
// setup, with the terminal at its current size.
func (s *resumableSession) startOn(client *ssh.Client) (ssh.Channel, <-chan *ssh.Request, error) {
	s.mu.Lock()
	envs := append([][]byte(nil), s.envs...)
	pty := *s.pty
	start := *s.start
	s.mu.Unlock()

	upChan, upReqs, err := client.OpenChannel("session", nil)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range envs {
		// Upstreams commonly refuse variables they do not list; the
		// original request's answer was the member's to see, not ours.
		_, _ = upChan.SendRequest("env", true, e)
	}
	for _, req := range []struct {
		typ     string
		payload []byte
	}{
		{"pty-req", ssh.Marshal(pty)},
		{start.typ, start.payload},
	} {
		ok, err := upChan.SendRequest(req.typ, true, req.payload)
		if err == nil && !ok {
			err = errors.New("upstream refused " + req.typ)
		}
		if err != nil {
			_ = upChan.Close()
			return nil, nil, err
		}
	}
	return upChan, upReqs, nil
}
