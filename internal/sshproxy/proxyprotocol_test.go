package sshproxy

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/forgeutah/forge-proxy/internal/sshkey"
	"github.com/forgeutah/forge-proxy/internal/user"
)

// dialVia connects the way a TCP forwarder (Fly's proxy_proto handler)
// does: it writes a PROXY protocol v1 header naming clientAddr, then speaks
// SSH. An empty clientAddr sends no header.
func dialVia(t *testing.T, h *harness, clientAddr string, signer ssh.Signer) (*ssh.Client, error) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", h.listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if clientAddr != "" {
		host, port, err := net.SplitHostPort(clientAddr)
		if err != nil {
			t.Fatalf("clientAddr: %v", err)
		}
		if _, err := fmt.Fprintf(raw, "PROXY TCP4 %s 10.0.0.1 %s 2222\r\n", host, port); err != nil {
			t.Fatalf("write header: %v", err)
		}
	}
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(raw, h.listener.Addr().String(), &ssh.ClientConfig{
		User:            "forge",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // test only
	})
	if err != nil {
		raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

func registerKey(h *harness, signer ssh.Signer) {
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	h.keys.byFingerprint[fp] = &sshkey.Key{Fingerprint: fp, UserID: 7}
	h.users.users[7] = &user.User{ID: 7, Email: "member@example.com", Roles: []string{"ai-dev"}}
}

// TestProxyProtocol_ClientAddrComesFromTheHeader proves that behind a
// forwarder the forwarder's own address never reaches the audit trail: the
// AuthenticatedConn carries the address the PROXY header names.
func TestProxyProtocol_ClientAddrComesFromTheHeader(t *testing.T) {
	h := startHarness(t, func(h *harness) { h.proxyProtocol = true })
	signer := genClientSigner(t)
	registerKey(h, signer)

	client, err := dialVia(t, h, "203.0.113.7:51234", signer)
	if err != nil {
		t.Fatalf("dial through forwarder: %v", err)
	}
	defer client.Close()

	deadline := time.Now().Add(2 * time.Second)
	for len(h.forward.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	conns := h.forward.snapshot()
	if len(conns) != 1 {
		t.Fatalf("forwarder invoked %d times, want 1", len(conns))
	}
	if got := conns[0].ClientAddr; got != "203.0.113.7:51234" {
		t.Errorf("ClientAddr = %q, want the address from the PROXY header", got)
	}
}

// TestProxyProtocol_ConnectionWithoutHeaderIsRefused proves a connection
// that skipped the forwarder cannot sign in, even with a registered key,
// and is not reported as a failed handshake (health checks arrive this
// way).
func TestProxyProtocol_ConnectionWithoutHeaderIsRefused(t *testing.T) {
	h := startHarness(t, func(h *harness) { h.proxyProtocol = true })
	signer := genClientSigner(t)
	registerKey(h, signer)

	client, err := dialVia(t, h, "", signer)
	if err == nil {
		client.Close()
		t.Fatal("connection with no PROXY header signed in")
	}

	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(h.logBuf.String(), "ssh_no_proxy_header") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	logs := h.logBuf.String()
	if !strings.Contains(logs, "ssh_no_proxy_header") {
		t.Errorf("missing ssh_no_proxy_header log; logs:\n%s", logs)
	}
	if strings.Contains(logs, "ssh_handshake_failed") {
		t.Errorf("headerless connection logged as a failed handshake; logs:\n%s", logs)
	}
	if n := len(h.forward.snapshot()); n != 0 {
		t.Errorf("forwarder invoked %d times, want 0", n)
	}
}

// TestProxyProtocol_OffByDefault proves that without the option a plain
// connection works and a PROXY header cannot set the client address. (The
// SSH handshake skips lines sent before the version string, so the header
// is ignored, not rejected.)
func TestProxyProtocol_OffByDefault(t *testing.T) {
	h := startHarness(t)
	signer := genClientSigner(t)
	registerKey(h, signer)

	for _, claimed := range []string{"", "203.0.113.7:51234"} {
		client, err := dialVia(t, h, claimed, signer)
		if err != nil {
			continue // refusing the header outright would be fine too
		}
		defer client.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for len(h.forward.snapshot()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	conns := h.forward.snapshot()
	if len(conns) == 0 {
		t.Fatal("plain connection did not sign in")
	}
	for _, c := range conns {
		if strings.HasPrefix(c.ClientAddr, "203.0.113.7") {
			t.Errorf("ClientAddr = %q: a PROXY header was honoured with ProxyProtocol off", c.ClientAddr)
		}
	}
}
