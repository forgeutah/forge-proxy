package sshproxy

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// appUpstream turns a testUpstream into a stand-in for an application
// behind the bastion (forge-bbs). Each session prints a line naming which
// session it is and the terminal size it was given, then obeys one-word
// commands on its input:
//
//	quit     end normally, exit status 0
//	restart  end with RestartExitStatus, as a restarting app would
//	die      drop the whole connection with no exit status
type appUpstream struct {
	*testUpstream
	sessions atomic.Int32

	mu     sync.Mutex
	starts []string // "shell" / "exec:<cmd>" of every session started
}

func newAppUpstream(t *testing.T) *appUpstream {
	a := &appUpstream{testUpstream: newTestUpstream(t)}
	a.setSessionHandler(func(_ *testing.T, ch ssh.Channel, reqs <-chan *ssh.Request) {
		var cols, rows uint32
		hasPTY := false
		started := false
		for r := range reqs {
			switch r.Type {
			case "pty-req":
				var p ptyRequest
				if err := ssh.Unmarshal(r.Payload, &p); err == nil {
					cols, rows, hasPTY = p.Columns, p.Rows, true
				}
			case "shell", "exec":
				what := r.Type
				if r.Type == "exec" {
					var m struct{ Command string }
					_ = ssh.Unmarshal(r.Payload, &m)
					what += ":" + m.Command
				}
				a.mu.Lock()
				a.starts = append(a.starts, what)
				a.mu.Unlock()
				started = true
			}
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
			if started {
				break
			}
		}
		go ssh.DiscardRequests(reqs)

		n := a.sessions.Add(1)
		fmt.Fprintf(ch, "session %d pty=%v %dx%d\n", n, hasPTY, cols, rows)

		sc := bufio.NewScanner(ch)
		for sc.Scan() {
			switch strings.TrimSpace(sc.Text()) {
			case "quit":
				sendExitStatus(ch, 0)
				_ = ch.Close()
				return
			case "restart":
				sendExitStatus(ch, RestartExitStatus)
				_ = ch.Close()
				return
			case "die":
				a.killConns()
				return
			}
		}
		_ = ch.Close()
	})
	return a
}

func (a *appUpstream) startsSnapshot() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.starts...)
}

// fastReconnect shortens the reconnect timing for the duration of a test.
func fastReconnect(t *testing.T, window time.Duration) {
	t.Helper()
	oldW, oldI := reconnectWindow, reconnectInterval
	reconnectWindow, reconnectInterval = window, 20*time.Millisecond
	t.Cleanup(func() { reconnectWindow, reconnectInterval = oldW, oldI })
}

// memberSession is a member's interactive session through the bastion.
type memberSession struct {
	t      *testing.T
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	lines  chan string
	waitCh chan error
}

// openMemberSession connects through the bastion at addr. withPTY asks for
// an 80x24 terminal; start runs a shell when cmd is empty, else exec.
func openMemberSession(t *testing.T, addr string, withPTY bool, cmd string) *memberSession {
	t.Helper()
	client := dialBastion(t, addr)
	t.Cleanup(func() { _ = client.Close() })
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if withPTY {
		if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
			t.Fatalf("RequestPty: %v", err)
		}
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if cmd == "" {
		err = sess.Shell()
	} else {
		err = sess.Start(cmd)
	}
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	m := &memberSession{t: t, client: client, sess: sess, stdin: stdin, lines: make(chan string, 64), waitCh: make(chan error, 1)}
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			m.lines <- sc.Text()
		}
		close(m.lines)
	}()
	go func() { m.waitCh <- sess.Wait() }()
	return m
}

// expectLine reads lines until one contains want.
func (m *memberSession) expectLine(want string) string {
	m.t.Helper()
	deadline := time.After(5 * time.Second)
	var seen []string
	for {
		select {
		case l, ok := <-m.lines:
			if !ok {
				m.t.Fatalf("session output ended before %q; saw %q", want, seen)
			}
			seen = append(seen, l)
			if strings.Contains(l, want) {
				return l
			}
		case <-deadline:
			m.t.Fatalf("no line containing %q within 5s; saw %q", want, seen)
		}
	}
}

func (m *memberSession) send(cmd string) {
	m.t.Helper()
	if _, err := io.WriteString(m.stdin, cmd+"\n"); err != nil {
		m.t.Fatalf("send %q: %v", cmd, err)
	}
}

// wait returns the session's final error (nil for exit status 0).
func (m *memberSession) wait() error {
	m.t.Helper()
	select {
	case err := <-m.waitCh:
		return err
	case <-time.After(5 * time.Second):
		m.t.Fatal("session did not end within 5s")
		return nil
	}
}

func reconnecting(u *Upstream) { u.Reconnect = true }

// TestResume_UpstreamCrashKeepsTheMemberConnected is the reason the mode
// exists: the upstream drops with no warning, the member's connection
// stays up, and they land in a fresh session with their terminal at its
// current size, not the size it had when they first connected.
func TestResume_UpstreamCrashKeepsTheMemberConnected(t *testing.T) {
	fastReconnect(t, 5*time.Second)
	app := newAppUpstream(t)
	addr, _ := startForwarderBastionOpts(t, app.testUpstream, ssh.InsecureIgnoreHostKey(), reconnecting)

	m := openMemberSession(t, addr, true, "")
	m.expectLine("session 1 pty=true 80x24")

	if err := m.sess.WindowChange(40, 120); err != nil {
		t.Fatalf("WindowChange: %v", err)
	}
	// A request sent after it proves the bastion has processed the resize
	// before the upstream goes away.
	if _, err := m.sess.SendRequest("ping@test", true, nil); err != nil {
		t.Fatalf("ping: %v", err)
	}

	m.send("die")
	m.expectLine("Reconnecting")
	m.expectLine("session 2 pty=true 120x40")

	// The new session is live in both directions and can end normally.
	m.send("quit")
	if err := m.wait(); err != nil {
		t.Fatalf("session ended with %v, want exit status 0", err)
	}
	if got := app.startsSnapshot(); len(got) != 2 || got[0] != "shell" || got[1] != "shell" {
		t.Errorf("upstream saw starts %q, want two shells", got)
	}
}

// TestResume_RestartExitStatusReconnects covers the polite restart: the
// upstream ends the session with RestartExitStatus, and the member is
// brought back without ever seeing that status.
func TestResume_RestartExitStatusReconnects(t *testing.T) {
	fastReconnect(t, 5*time.Second)
	app := newAppUpstream(t)
	addr, _ := startForwarderBastionOpts(t, app.testUpstream, ssh.InsecureIgnoreHostKey(), reconnecting)

	m := openMemberSession(t, addr, true, "bbs --room general")
	m.expectLine("session 1")
	m.send("restart")
	m.expectLine("session 2")
	m.send("restart")
	m.expectLine("session 3")
	m.send("quit")
	if err := m.wait(); err != nil {
		t.Fatalf("session ended with %v, want exit status 0", err)
	}
	for i, got := range app.startsSnapshot() {
		if got != "exec:bbs --room general" {
			t.Errorf("start %d = %q, want the member's original command replayed", i+1, got)
		}
	}
}

// TestResume_MemberQuitEndsTheSession proves an ordinary exit is not
// mistaken for a drop: the member leaves and is not pulled back in.
func TestResume_MemberQuitEndsTheSession(t *testing.T) {
	fastReconnect(t, 5*time.Second)
	app := newAppUpstream(t)
	addr, _ := startForwarderBastionOpts(t, app.testUpstream, ssh.InsecureIgnoreHostKey(), reconnecting)

	m := openMemberSession(t, addr, true, "")
	m.expectLine("session 1")
	m.send("quit")
	if err := m.wait(); err != nil {
		t.Fatalf("session ended with %v, want exit status 0", err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := app.sessions.Load(); n != 1 {
		t.Errorf("upstream ran %d sessions, want 1", n)
	}
}

// TestResume_NonInteractiveCommandIsNotRunAgain proves a command with no
// terminal is never replayed: running it twice could repeat its effects.
func TestResume_NonInteractiveCommandIsNotRunAgain(t *testing.T) {
	fastReconnect(t, 5*time.Second)
	app := newAppUpstream(t)
	addr, _ := startForwarderBastionOpts(t, app.testUpstream, ssh.InsecureIgnoreHostKey(), reconnecting)

	m := openMemberSession(t, addr, false, "export-everything")
	m.expectLine("session 1 pty=false")
	m.send("die")
	if err := m.wait(); err == nil {
		t.Fatal("session ended cleanly after the upstream died")
	}
	time.Sleep(100 * time.Millisecond)
	if n := app.sessions.Load(); n != 1 {
		t.Errorf("upstream ran %d sessions, want 1", n)
	}
}

// TestResume_GivesUpWhenTheUpstreamStaysDown proves the wait is bounded:
// the member is told and their ssh exits non-zero.
func TestResume_GivesUpWhenTheUpstreamStaysDown(t *testing.T) {
	fastReconnect(t, 300*time.Millisecond)
	app := newAppUpstream(t)
	addr, _ := startForwarderBastionOpts(t, app.testUpstream, ssh.InsecureIgnoreHostKey(), reconnecting)

	m := openMemberSession(t, addr, true, "")
	m.expectLine("session 1")
	_ = app.listener.Close() // nothing to come back to
	m.send("die")
	m.expectLine("Reconnecting")
	m.expectLine("Could not reconnect")
	err := m.wait()
	exitErr, ok := err.(*ssh.ExitError)
	if !ok || exitErr.ExitStatus() != 1 {
		t.Fatalf("session ended with %v, want exit status 1", err)
	}
}

// TestResume_MemberLeavingDuringReconnectStopsIt proves the proxy does not
// start a session for someone who has gone: the member disconnects while
// the proxy is waiting to redial, and the upstream, which is up and
// accepting, never sees a second session.
func TestResume_MemberLeavingDuringReconnectStopsIt(t *testing.T) {
	fastReconnect(t, 30*time.Second)
	reconnectInterval = 300 * time.Millisecond
	app := newAppUpstream(t)
	addr, _ := startForwarderBastionOpts(t, app.testUpstream, ssh.InsecureIgnoreHostKey(), reconnecting)

	m := openMemberSession(t, addr, true, "")
	m.expectLine("session 1")
	m.send("die")
	m.expectLine("Reconnecting")
	_ = m.client.Close()

	time.Sleep(3 * reconnectInterval)
	if n := app.sessions.Load(); n != 1 {
		t.Errorf("upstream ran %d sessions, want 1", n)
	}
}

// TestResume_OffByDefault proves an upstream without the option behaves as
// before: when it drops, so does the member.
func TestResume_OffByDefault(t *testing.T) {
	fastReconnect(t, 5*time.Second)
	app := newAppUpstream(t)
	addr, _ := startForwarderBastionOpts(t, app.testUpstream, ssh.InsecureIgnoreHostKey())

	m := openMemberSession(t, addr, true, "")
	m.expectLine("session 1")
	m.send("die")
	if err := m.wait(); err == nil {
		t.Fatal("session ended cleanly after the upstream died")
	}
	time.Sleep(100 * time.Millisecond)
	if n := app.sessions.Load(); n != 1 {
		t.Errorf("upstream ran %d sessions, want 1", n)
	}
}
