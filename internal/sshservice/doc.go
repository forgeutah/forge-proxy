// Package sshservice is the small authenticated API that lets a Forge app
// which runs its own SSH server (forge-bbs is the first) use the proxy as its
// identity provider.
//
// Such an app terminates SSH itself, so it knows which public key a client
// proved possession of but not who that is. It asks the proxy two questions:
//
//	GET  /internal/ssh/identity?fingerprint=SHA256:…   who owns this key?
//	POST /internal/ssh/enroll   {"public_key": "…"}     start linking this key
//
// Enrollment reuses the sshenroll flow unchanged: the proxy mints the same
// one-time URL the SSH bastion prints, the member opens it, checks the
// fingerprint, signs in with Slack, and the key is bound to their account.
// The app shows the URL and polls the identity endpoint until it answers.
//
// Every request carries a per-service bearer token (SSH_SERVICE_TOKENS). The
// API never accepts a fingerprint as proof of anything: it only reports what
// the ssh_keys table already says, to a caller that is trusted to have
// verified key possession.
package sshservice
