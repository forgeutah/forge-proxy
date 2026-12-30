package auth

import "testing"

// The SSH enrollment page sends a visitor to sign in and back. Its address,
// on the auth host with the one-time token in the path, must pass as a
// return_to for every way of signing in.
func TestValidate_AcceptsTheSSHEnrollmentPage(t *testing.T) {
	const page = "https://auth.forgeut.dev/ssh/enroll/Mpt5_hAX9hEnHW9IiEXtmrJJ1qdH1v0mjtTZkkDaHWA"
	got, err := Validate(page, "forgeut.dev")
	if err != nil || got != page {
		t.Fatalf("Validate = %q, %v; want it unchanged", got, err)
	}
}
