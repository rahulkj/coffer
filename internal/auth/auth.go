// Package auth holds password hashing and bearer-token minting — the two
// places where a credential is created or checked, and nowhere else.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/rahulkj/coffer/internal/argon2"

	"github.com/rahulkj/coffer/internal/rng"
)

// Argon2id parameters.
//
// These are the OWASP-recommended values (64 MiB, t=3, p=4) rather than the
// lighter ones a test suite would prefer: this hash is the only thing between
// an attacker with the database and a user's password, and a secrets store is
// precisely the target that makes a fast hash a bad idea. Tests that need
// speed call hashWith with their own parameters instead of weakening these.
const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024 // KiB
	argonThreads uint8  = 4
	argonKeyLen  uint32 = 32
	argonSaltLen        = 16
)

var (
	// ErrBadCredentials is returned for both an unknown user and a wrong
	// password. Splitting them would tell an attacker which usernames exist,
	// which is the first thing a password spray needs.
	ErrBadCredentials = errors.New("invalid username or password")

	// ErrWeakPassword rejects passwords that would be trivial to crack even
	// behind Argon2, or that are a known placeholder.
	ErrWeakPassword = errors.New("password is too weak")
)

// MinPasswordLength is enforced at every entry point, including the bootstrap
// admin and the API. A secrets store that accepts "admin" as a password is
// not a secrets store.
const MinPasswordLength = 12

// CheckPasswordStrength refuses the passwords that actually get chosen.
//
// # What this does and does not do
//
// It enforces a length floor, a length ceiling, and a blocklist of whole
// passwords. It deliberately does NOT impose a composition rule — no
// required character classes, and no substring ban.
//
// That is a considered choice, following NIST SP 800-63B §5.1.1.2, which
// advises verifiers to check proposed passwords against a blocklist of
// common and compromised values rather than to impose composition rules.
// Composition rules push people toward exactly the mutations that are on
// every cracking list: `Password1!`. Substring bans are worse — a rule that
// rejects `a-second-admin-pass` because it contains "admin" refuses a
// 19-character passphrase while accepting `Adm1n!` at 7. The earlier
// version of this function did exactly that, and a test caught it.
//
// Length is the property that actually resists guessing, so it is the
// primary gate. The blocklist catches the handful of values that appear in
// every credential-stuffing list and that a length rule alone would let
// through — `passwordpassword` clears the length bar and is still worthless.
func CheckPasswordStrength(pw string) error {
	if len(pw) < MinPasswordLength {
		return fmt.Errorf("%w: must be at least %d characters", ErrWeakPassword, MinPasswordLength)
	}
	if len(pw) > 1024 {
		// A very long password costs far more to hash than the sender spent
		// producing it. Refusing bounds the Argon2 allocation, which is the
		// only thing between a request and a 64 MiB allocation per attempt.
		return fmt.Errorf("%w: must be at most 1024 characters", ErrWeakPassword)
	}

	// The blocklist is compared whole, case-insensitively, after folding
	// digits and symbols the substitutions everyone makes: `P@ssw0rd!` is
	// the same entry as `password`, and normalizing catches it without
	// banning the letters.
	normalized := normalizeForBlocklist(pw)
	if commonPasswords[normalized] {
		return fmt.Errorf("%w: this is one of the most commonly used passwords", ErrWeakPassword)
	}

	// Structural checks. A blocklist alone would need an entry for every
	// stretch and mutation, and that set is unbounded — `passwordpassword`
	// and `1234567890123456` are both weak for reasons no word list
	// captures: one repeats, one has no entropy beyond its length.
	if repeated, unit := hasRepeatedUnit(pw); repeated {
		return fmt.Errorf("%w: must not be %q repeated", ErrWeakPassword, unit)
	}
	if reason := isPredictable(pw); reason != "" {
		return fmt.Errorf("%w: %s", ErrWeakPassword, reason)
	}

	return nil
}

// normalizeForBlocklist folds a password to its recognizable core: lowercased,
// with the common letter-for-digit and symbol-for-letter substitutions undone,
// and decorative punctuation dropped.
//
// What is NOT folded matters as much as what is. `1` is left alone because
// folding it is ambiguous — it stands for `i`, for `l`, and for nothing at
// all depending on where it sits — and the cases it would catch are handled
// structurally by isPredictable instead. Word separators (`-`, `_`, space) are
// kept too, so `correct-horse-battery-staple` does not collapse onto
// `correcthorsebatterystaple` and inherit a verdict about a different string.
func normalizeForBlocklist(pw string) string {
	var b strings.Builder
	b.Grow(len(pw))
	for _, r := range strings.ToLower(pw) {
		switch r {
		case '0':
			b.WriteRune('o')
		case '3':
			b.WriteRune('e')
		case '4':
			b.WriteRune('a')
		case '5':
			b.WriteRune('s')
		case '7':
			b.WriteRune('t')
		case '@':
			b.WriteRune('a')
		case '$':
			b.WriteRune('s')
		case '.', ',', '!', '?', ';', ':':
			// Terminal and decorative punctuation disappears, so
			// `password.` and `password` fold together. These are the
			// characters people append when a site demands "add a symbol".
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// isPredictable reports why a password has no entropy beyond its length, or
// "" if it has some.
//
// Two patterns are caught, both structural rather than listed:
//
//   - A password made only of digits is a stretched PIN. Length does not help
//     a numeric-only string against a tool that tries sequences, and the set
//     of them is small enough to guess without a dictionary.
//   - A long monotonic digit run — `123456`, `987654` — is a sequence, not a
//     chosen value. The threshold is 6 so that a year (`2026`) or a short date
//     (`0115`) in an otherwise good passphrase is not mistaken for one.
func isPredictable(pw string) string {
	digits := 0
	for _, r := range pw {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	if digits == len(pw) && len(pw) >= MinPasswordLength {
		return "must not consist only of digits"
	}
	if longestDigitRun(pw) >= 6 {
		return "must not contain a run of six or more sequential digits"
	}
	return ""
}

// longestDigitRun returns the length of the longest ascending-by-one or
// descending-by-one run of consecutive digits.
//
// Runs are directional: `78` followed by `9` continues, but `78` followed by
// `1` does not — the second digit starts a fresh run rather than extending a
// reversed one, which would otherwise let `...781234...` count a turn as a
// single sequence.
func longestDigitRun(s string) int {
	best, cur := 0, 0
	var prev rune
	prevDelta := 0
	inRun := false

	for _, r := range s {
		if r < '0' || r > '9' {
			inRun = false
			cur = 0
			continue
		}
		if !inRun {
			cur, inRun, prevDelta = 1, true, 0
		} else {
			d := int(r - prev)
			switch {
			case d == 1 && prevDelta >= 0, d == -1 && prevDelta <= 0:
				cur++
				prevDelta = d
			case d == 1, d == -1:
				// Direction changed: start again counting the step.
				cur, prevDelta = 2, d
			default:
				cur, inRun, prevDelta = 1, false, 0
			}
		}
		if cur > best {
			best = cur
		}
		prev = r
	}
	return best
}

// commonPasswords is the whole-password blocklist, keyed by normalized form.
//
// Comparison is exact, never substring — which is why this list is short.
// Stretched and mutated variants (`passwordpassword`, `P@ssw0rdP@ssw0rd`) are
// caught by hasRepeatedUnit, and numeric ones by isPredictable. Only entries
// that are weak for neither reason belong here: long, non-repeating, and still
// on every cracking list.
//
// The short entries (`password`, `letmein`) are kept as anchors even though
// the length floor rejects them outright — they document what the folding in
// normalizeForBlocklist exists to reach, and they would catch a future caller
// that loosens the floor.
var commonPasswords = map[string]bool{
	"administratorpassword":     true,
	"passwordadministrator":     true,
	"qwertyuiopasdfgh":          true,
	"qwertyuiopasdfghjkl":       true,
	"asdfghjklqweruiop":         true,
	"1qaz2wsx3edc4rfv":          true,
	"zaq12wsxcde3vfrtgb":        true,
	"iloveyouiloveyou":          true,
	"trustno1trustno1":          true,
	"monkeymonkeymonkey":        true,
	"starwarsstarwars":          true,
	"supermansuperman":          true,
	"footballfootball":          true,
	"changemechangeme":          true,
	"letmeinletmeinletmein":     true,
	"administrator12345678":     true,
	"password1234567890":        true,
	"secretssecretssecret":      true,
	"coffercoffercoffer":        true,
	"password":                  true,
	"passwordpassword":          true,
	"passwordpasswordpassword":  true,
	"letmein":                   true,
	"iloveyou":                  true,
	"changeme":                  true,
	"administrator":             true,
	"correcthorsebatterystaple": true,
}

// hasRepeatedUnit reports whether s is one unit repeated to reach length.
//
// Units run up to half the string, which is the largest bound that can still
// repeat: a unit longer than n/2 needs more than one copy to fill n. That
// makes the check exhaustive rather than heuristic — every s that is exactly
// k copies of a prefix is found, including `abcdabcdabcdabcd` (unit 4) and
// `letmeinletmeinletmein` (unit 7). A quarter-length bound, the obvious
// optimization, misses the second one and lets a famous password through
// simply because it was repeated three times instead of four.
//
// Returns the unit so the error message can name what was rejected.
func hasRepeatedUnit(s string) (bool, string) {
	n := len(s)
	if n < MinPasswordLength {
		return false, ""
	}
	for u := 1; u <= n/2; u++ {
		if n%u != 0 {
			continue
		}
		unit := s[:u]
		ok := true
		for i := u; i < n; i += u {
			if s[i:i+u] != unit {
				ok = false
				break
			}
		}
		if ok {
			return true, unit
		}
	}
	return false, ""
}

// HashPassword returns a PHC-formatted Argon2id hash:
//
//	$argon2id$v=19$m=65536,t=3,p=4$<salt-b64>$<hash-b64>
//
// The parameter block is stored inside the string rather than kept in config,
// so parameters can be raised later and old hashes still verify — and so a
// hash written by a previous version is never checked with the wrong cost.
func HashPassword(pw string) (string, error) {
	if err := CheckPasswordStrength(pw); err != nil {
		return "", err
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return hashWith(pw, salt, argonTime, argonMemory, argonThreads, argonKeyLen), nil
}

// HashPasswordForTiming returns a hash of a value nobody knows, used by the
// login handler to spend the same Argon2 cost on an unknown username as on a
// real one.
//
// Without it, a missing user returns faster than a wrong password and the
// server becomes an oracle for which usernames exist — exactly what a
// password spray needs to begin. The hash is built once, at init, so the
// login path never has to allocate a 64 MiB Argon2 buffer per miss.
//
// Verification against it always fails: the password is 64 bytes of zeros,
// and no caller ever supplies it.
func HashPasswordForTiming() (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	unknown := make([]byte, 64)
	return hashWith(string(unknown), salt, argonTime, argonMemory, argonThreads, argonKeyLen), nil
}

func hashWith(pw string, salt []byte, time, memory uint32, threads uint8, keyLen uint32) string {
	derived := argon2.IDKey([]byte(pw), salt, time, memory, threads, keyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memory, time, threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(derived),
	)
}

// VerifyPassword checks a password against a stored hash.
//
// Every failure — malformed hash, unknown algorithm, wrong password — returns
// false with no error, so the caller cannot accidentally distinguish them in
// a response. Comparison is constant-time; a timing difference here is a
// free oracle for the password bytes.
func VerifyPassword(encoded, pw string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false
	}

	var version int
	var memory, time uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return false
	}
	if version != argon2.Version {
		return false
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &time, &threads); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false
	}

	got := argon2.IDKey([]byte(pw), salt, time, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// MintToken returns a new opaque bearer token and the value stored for it.
//
// The token is 32 random bytes, base64url without padding — long enough that
// guessing is hopeless, and free of characters that a shell, a YAML file or a
// copy/paste would mangle.
//
// What gets persisted is SHA-256 of the token, not the token. A dump of the
// tokens table therefore yields nothing that can be presented as a
// credential. SHA-256 rather than Argon2 is deliberate: the input is 256 bits
// of CSPRNG output, not a human password, so there is nothing to guess and
// the speed lets a token be checked on every request.
func MintToken() (token string, tokenHash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, HashToken(token), nil
}

// HashToken is the stored form of a token. Exported because the store layer
// must compute it on lookup without learning to mint tokens.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// GeneratePassword returns a random password for the bootstrap admin, for
// operators who would otherwise pick something weak on the one boot that
// matters.
//
// It is a named convenience over rng.Password rather than a second
// implementation. The bootstrap credential and every credential minted by
// `keyring passgen` or the generate endpoint should come from one place, so
// "what does a generated password look like in this system" has one answer
// instead of two that have to be kept in step.
//
// The parameters are stated rather than inherited from the package defaults
// on purpose: this is the one credential that is printed to a log and exists
// nowhere else, so a change to a default should not silently change it.
func GeneratePassword() (string, error) {
	return rng.Password(rng.Options{
		Length:   24,
		Alphabet: rng.AlphabetReadable,
	})
}
