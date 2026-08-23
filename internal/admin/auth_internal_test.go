package admin

import "testing"

// The login state carries what has to survive the round trip to the identity provider,
// and one of those things now decides whether somebody without an administrative role
// gets a session at all. A cookie that does not parse must yield nothing usable.
func TestSplitLoginState(t *testing.T) {
	t.Parallel()

	state, nonce, verifier, purpose, ok := splitLoginState("s.n.v." + purposeEnrol)
	if !ok || state != "s" || nonce != "n" || verifier != "v" || purpose != purposeEnrol {
		t.Fatalf("got %q %q %q %q ok=%v", state, nonce, verifier, purpose, ok)
	}

	// An ordinary administrative sign-in carries no purpose, and the empty field is the
	// difference between "came from a tile" and "did not".
	if _, _, _, purpose, ok := splitLoginState("s.n.v."); !ok || purpose != "" {
		t.Errorf("purpose = %q, ok = %v; want empty and ok", purpose, ok)
	}

	// A verifier is opaque; anything after the third separator belongs to the purpose and
	// must not be able to shorten the verifier by containing one.
	if _, _, verifier, purpose, _ := splitLoginState("s.n.v.a.b"); verifier != "v" || purpose != "a.b" {
		t.Errorf("verifier = %q, purpose = %q", verifier, purpose)
	}
}

func TestSplitLoginState_MustNot_AcceptAMalformedCookie(t *testing.T) {
	t.Parallel()

	// The three-part form is what the previous release wrote. It must not be accepted:
	// read as a purpose-less state it would be indistinguishable from a fresh one, and
	// the verifier would be wrong anyway.
	// The last three are the dangerous shape: an empty state compares equal to a callback
	// that carries no state parameter, which is the check standing between a response and
	// the browser it was meant for.
	for _, raw := range []string{"", "s", "s.n", "s.n.v", "...", "..v.", ".n.v."} {
		if _, _, _, _, ok := splitLoginState(raw); ok {
			t.Errorf("splitLoginState(%q) was accepted", raw)
		}
	}
}
