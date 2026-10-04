package auth

import (
	"strings"
	"testing"
)

// The length floor is the primary control. Anything shorter is refused
// regardless of what is in it.
func TestPasswordLengthFloor(t *testing.T) {
	if err := CheckPasswordStrength(strings.Repeat("a", MinPasswordLength-1)); err == nil {
		t.Errorf("a %d-character password was accepted, want a floor of %d",
			MinPasswordLength-1, MinPasswordLength)
	}
	// The exact floor, with varied characters — a repeated one would be
	// refused by the repeat check below, which is a separate rule and
	// would mask this one.
	if err := CheckPasswordStrength("c0ffer-f1ne!"); err != nil {
		t.Errorf("a password at exactly the floor was rejected: %v", err)
	}
	// A bound is only real if it is enforced on both sides — an unbounded
	// password is an unbounded Argon2 allocation per login attempt.
	if err := CheckPasswordStrength(strings.Repeat("a", 1025)); err == nil {
		t.Error("a 1025-character password was accepted, want a ceiling of 1024")
	}
}

// A composition rule — requiring classes, or banning a substring — rejects
// good passphrases and steers people toward `Password1!`.
//
// This is the regression test for the bug this rule actually had: the
// original implementation banned the substring "admin", so a perfectly good
// 19-character passphrase was refused while `Adm1n!` at 7 characters passed.
// The rule now checks whole passwords only, per NIST SP 800-63B.
func TestNoCompositionRules(t *testing.T) {
	good := []string{
		"a-second-admin-pass", // contains a banned word as a substring
		"correct-horse-battery-staple",
		"rotate-the-admin-credentials-monthly",
		"c0ffer-Super-Secret-Key!",
		"my password has spaces", // spaces are fine; they add entropy
		"Tr0ub4dor&3-not-really",
		"aaaaaaaaaa-b-not-repeated", // long, varied enough, not a repeat
	}
	for _, pw := range good {
		if err := CheckPasswordStrength(pw); err != nil {
			t.Errorf("CheckPasswordStrength(%q) = %v — a composition rule is rejecting a sound passphrase",
				pw, err)
		}
	}
}

// The blocklist is a whole-password check. Each of these clears the length
// floor on its own or is a stretched/mutated form of a famous password, and
// every one of them should be refused.
func TestBlocklistWholePassword(t *testing.T) {
	weak := []string{
		"passwordpassword", // stretched to clear the length floor
		"P@ssw0rdP@ssw0rd", // same, after the substitutions people make
		"passwordpasswordpassword",
		"correcthorsebatterystaple", // the canonical example passphrase
		"1234567890123456",          // pure digit run
		"abcdabcdabcdabcd",          // one unit repeated
		"aaaaaaaaaaaaaa",
		"letmeinletmeinletmein",
		"administratorpassword",
	}
	for _, pw := range weak {
		if err := CheckPasswordStrength(pw); err == nil {
			t.Errorf("CheckPasswordStrength(%q) = nil, want it refused as common", pw)
		}
	}
}

// Fold the substitutions everyone makes, so `P@ssw0rd12345` folds back to
// the same entry as `password` rather than slipping through.
func TestBlocklistFoldsSubstitutions(t *testing.T) {
	cases := map[string]string{
		"P@ssw0rd":  "password",
		"p@ssword":  "password",
		"passw0rd":  "password",
		"PASSWORD":  "password",
		"password.": "password", // trailing punctuation folds away
		"password!": "password",
		"Le7m3in":   "letmein",
	}
	for in, want := range cases {
		if got := normalizeForBlocklist(in); got != want {
			t.Errorf("normalizeForBlocklist(%q) = %q, want %q", in, got, want)
		}
	}
}

// The folded form must actually be what the blocklist is looked up in —
// otherwise the folding above is dead code.
func TestMutatedCommonPasswordsAreRefused(t *testing.T) {
	for _, pw := range []string{"P@ssw0rdP@ssw0rd", "PASSW0RDPASSW0RD"} {
		if err := CheckPasswordStrength(pw); err == nil {
			t.Errorf("CheckPasswordStrength(%q) = nil, want refused — the substitution folding is not wired to the lookup",
				pw)
		}
	}
}

// A password of one short unit repeated has the length but not the entropy.
// The reported unit should be the thing that was rejected, so the message
// says something actionable.
func TestRepeatedUnitRejected(t *testing.T) {
	cases := []struct {
		pw   string
		want string
	}{
		{"abcabcabcabcabcabc", "abc"},
		{"abcdabcdabcdabcd", "abcd"},
		{"0123456701234567", "01234567"},
	}
	for _, tc := range cases {
		repeated, unit := hasRepeatedUnit(tc.pw)
		if !repeated {
			t.Errorf("hasRepeatedUnit(%q) = false, want true", tc.pw)
			continue
		}
		if unit != tc.want {
			t.Errorf("hasRepeatedUnit(%q) unit = %q, want %q", tc.pw, unit, tc.want)
		}
		if err := CheckPasswordStrength(tc.pw); err == nil {
			t.Errorf("CheckPasswordStrength(%q) = nil, want it refused as repeated", tc.pw)
		}
	}
}

// Strings that merely contain a repeated-looking substring are NOT rejected —
// only exact repetition of the whole string is. Over-eager matching here
// would reject ordinary passphrases again, which is the bug being fixed.
func TestNotARepeatIsAccepted(t *testing.T) {
	notRepeats := []string{
		"abcabcabcabc-xyz",   // a repeat plus other content
		"aa-bb-cc-dd-ee-ff",  // repeats a character, not the string
		"passwordpassword-x", // would match if the check were a substring one
	}
	for _, pw := range notRepeats {
		if repeated, _ := hasRepeatedUnit(pw); repeated {
			t.Errorf("hasRepeatedUnit(%q) = true, want false — the check must match the whole string only", pw)
		}
	}
}

func TestHashAndVerifyRoundTrip(t *testing.T) {
	pw := "a-second-admin-pass"
	encoded, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$") {
		t.Errorf("hash = %q, want an argon2id PHC string", encoded)
	}
	// The plaintext must not appear in the encoded form. That sounds
	// obvious, but a bug that skipped the hashing step would pass every
	// round-trip test ever written for it.
	if strings.Contains(encoded, pw) {
		t.Fatal("the plaintext password appears in its own hash")
	}
	if !VerifyPassword(encoded, pw) {
		t.Error("correct password rejected")
	}
	if VerifyPassword(encoded, "a-second-admin-pas") {
		t.Error("wrong password accepted")
	}
	if VerifyPassword(encoded, pw+"x") {
		t.Error("off-by-one password accepted")
	}
}

// Two hashes of the same password must differ — a fixed salt would make the
// hashes comparable across users, which is what a rainbow table needs.
func TestHashesAreSalted(t *testing.T) {
	pw := "another-good-passphrase"
	a, err := HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	b, err := HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Error("two hashes of the same password are identical — the salt is not random")
	}
	if !VerifyPassword(a, pw) || !VerifyPassword(b, pw) {
		t.Error("both hashes should verify the same password")
	}
}

// Malformed and wrong-algorithm hashes must fail closed. A stored hash that
// cannot be parsed should deny login, never admit it.
func TestVerifyFailsClosed(t *testing.T) {
	bad := []string{
		"",
		"not-a-hash",
		"$argon2i$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA",  // wrong algorithm
		"$argon2id$v=19$m=65536,t=3,p=4$c2FsdA",        // truncated
		"$argon2id$v=99$m=65536,t=3,p=4$c2FsdA$aGFzaA", // unknown version
		"$argon2id$v=19$m=65536,t=3,p=4$!!!$aGFzaA",    // bad salt encoding
	}
	for _, h := range bad {
		if VerifyPassword(h, "anything") {
			t.Errorf("VerifyPassword(%q) = true, want it to fail closed", h)
		}
	}
}

// Minted tokens are URL- and shell-safe: no padding, no +, no /, no =.
// A token that needs escaping is a token that gets mangled by the first
// tool it passes through, and a mangled token is a support ticket.
func TestMintedTokenIsOpaqueAndSafe(t *testing.T) {
	token, hash, err := MintToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(token) < 40 {
		t.Errorf("token = %d chars, want at least 40 for 256 bits of raw material", len(token))
	}
	for _, bad := range []string{"+", "/", "=", " ", "\n", "\t"} {
		if strings.Contains(token, bad) {
			t.Errorf("token contains %q — it must be URL- and shell-safe", bad)
		}
	}
	// What is stored must be a hash of the token, not the token. If they
	// matched, a dump of the tokens table would be a list of live
	// credentials.
	if hash == token {
		t.Fatal("the stored token hash equals the token")
	}
	if len(hash) != 64 {
		t.Errorf("hash = %d chars, want 64 hex characters of SHA-256", len(hash))
	}
	// The hash must be stable — it is the lookup key.
	if HashToken(token) != hash {
		t.Error("HashToken is not stable for the same input")
	}
	// And it must be specific: two tokens must not collide.
	other, otherHash, err := MintToken()
	if err != nil {
		t.Fatal(err)
	}
	if token == other {
		t.Error("two tokens are identical")
	}
	if hash == otherHash {
		t.Error("two tokens hash the same")
	}
}

// Generated bootstrap passwords must pass their own strength check. A
// generator that produces passwords the validator refuses would fail the
// first boot in the only situation where nobody is at a prompt to fix it.
func TestGeneratedPasswordPassesStrengthCheck(t *testing.T) {
	for i := 0; i < 20; i++ {
		pw, err := GeneratePassword()
		if err != nil {
			t.Fatal(err)
		}
		if len(pw) < MinPasswordLength {
			t.Errorf("generated password is %d chars, want at least %d", len(pw), MinPasswordLength)
		}
		if err := CheckPasswordStrength(pw); err != nil {
			t.Errorf("generated password %q failed its own check: %v", pw, err)
		}
	}
	// Two calls must not collide — a fixed bootstrap password would mean
	// every fresh deployment has the same admin credential.
	a, _ := GeneratePassword()
	b, _ := GeneratePassword()
	if a == b {
		t.Error("GeneratePassword returned the same value twice")
	}
}
