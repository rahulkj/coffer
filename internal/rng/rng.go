// Package rng draws the random values that become secrets: passwords for
// people, passwords for services, and nothing else.
//
// It is its own package so both binaries can mint a password without either
// one importing the other's machinery. cofferd needs it for the
// generate endpoint and already links internal/auth for Argon2id at login;
// keyring needs it to generate offline and must not pull the system's one
// KDF into a client binary to draw bytes from crypto/rand. Both call
// Password, so there is one definition of what a generated password looks
// like rather than two that have to be kept in step by hand.
package rng

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
)

// Alphabet names a character set. It is a string rather than a []byte so the
// value can travel over the API and be echoed back in a response without a
// second translation table.
type Alphabet string

const (
	// AlphabetReadable is the default: letters and digits with every
	// ambiguous character removed, plus - and _.
	//
	// Removed are 0/O, 1/l/I — a person reading a password off one screen
	// and typing it into another gets it wrong, and an operator who cannot
	// tell which of the two they just typed will rotate again rather than
	// debug it. The set is still 58 characters, so 24 of them is ~140 bits.
	AlphabetReadable Alphabet = "readable"

	// AlphabetAlnum is every letter and digit, ambiguous ones included. The
	// entropy per character is slightly higher, which matters when a length
	// budget is imposed by something other than taste — a 16-character
	// header token, say.
	AlphabetAlnum Alphabet = "alnum"

	// AlphabetHex is for systems that accept hex and nothing else: a header
	// that is validated against /^[0-9a-f]{40}$/, a checksum field, a
	// Kubernetes secret value that will be quoted.
	AlphabetHex Alphabet = "hex"

	// AlphabetBase64 is the URL-safe base64 alphabet, without padding. Not
	// standard base64: `+` and `/` are the two characters a URL query or a
	// path segment mangles, and a generated secret that has to be escaped
	// before use is a generated secret someone will escape wrongly.
	AlphabetBase64 Alphabet = "base64"
)

// alphabets maps a name to its character set.
//
// Duplicates are impossible to notice by eye and impossible to keep correct
// if two sets ever drift, so the sets are named rather than concatenated
// here — except for symbols, which is deliberately built from AlphabetAlnum
// so the two can never disagree about what a letter is.
var alphabets = map[Alphabet]string{
	AlphabetReadable: "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_",
	AlphabetAlnum:    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
	AlphabetHex:      "0123456789abcdef",
	AlphabetBase64:   "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_",
}

// symbolChars are the punctuation characters added by Options.Symbols.
//
// The set is the intersection of "accepted by a shell", "a YAML scalar",
// "a URL query", "a dotenv file" and "an INI value" — six characters. It is
// small on purpose. Every other common symbol needs quoting or escaping in
// at least one of those, and a password that must be escaped on the way into
// the system it is for is a password that will arrive wrong. ! ~ # $ % & * ( )
// [ ] { } | \ " ' are excluded for exactly that reason, and an operator who
// needs one of them wants a specific value, not a random one.
const symbolChars = "-_=+.@"

// Length bounds.
//
// The floor is auth.MinPasswordLength's value, stated here rather than
// imported to keep this package free of the Argon2 dependency: a generated
// credential below 12 characters is a short credential whatever the caller
// calls it. The ceiling bounds the loop and the string; it is generous
// because the point of a length flag is that some system has a field, and
// that field is not going to be wider than a kilobyte.
const (
	DefaultLength = 24
	MinLength     = 12
	MaxLength     = 1024
)

// Options is one generation request. The zero value is valid and asks for
// the default: 24 characters from AlphabetReadable.
type Options struct {
	// Length is the number of characters. Zero means DefaultLength.
	Length int
	// Alphabet is the character set. Empty means AlphabetReadable.
	Alphabet Alphabet
	// Symbols adds symbolChars to the set. It only changes the outcome for
	// alphabets that have room for punctuation: hex is left alone, because
	// "hex plus punctuation" is not hex and a caller asking for hex is
	// asking because something validates it.
	Symbols bool
}

// Password returns a fresh random string.
//
// Every character comes from crypto/rand, and the draw is unbiased:
// crypto/rand.Int rejects the tail of the byte range that would map two
// source values onto one alphabet entry. The previous version of the
// bootstrap generator used `b % len(alphabet)` and documented the resulting
// 0.15% bias as irrelevant, which it was for a 62-character set — but this
// function is also the one that gets asked for a single character out of a
// two-character alphabet in a test, and "irrelevant" is how a bias becomes a
// bug report.
func Password(o Options) (string, error) {
	alphabet, err := o.Alphabet.chars(o.Symbols)
	if err != nil {
		return "", err
	}

	length := o.Length
	if length == 0 {
		length = DefaultLength
	}
	if length < MinLength {
		return "", fmt.Errorf("password length %d is below the %d-character minimum — "+
			"a shorter value is not a weaker password, it is a shorter one", length, MinLength)
	}
	if length > MaxLength {
		return "", fmt.Errorf("password length %d exceeds the %d-character maximum", length, MaxLength)
	}

	// big.Int once, not per character: rand.Int takes a *big.Int upper bound
	// and this is 24-32 draws, so allocating per draw is pure garbage.
	upper := big.NewInt(int64(len(alphabet)))

	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, upper)
		if err != nil {
			// crypto/rand failing is not a condition this system can
			// continue through: the alternative is a predictable password,
			// which is worse than an error the operator has to see.
			return "", fmt.Errorf("generate password (is /dev/urandom available?): %w", err)
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}

// chars resolves the alphabet's character set, applying Options.Symbols.
func (a Alphabet) chars(symbols bool) (string, error) {
	if a == "" {
		a = AlphabetReadable
	}
	set, ok := alphabets[a]
	if !ok {
		return "", fmt.Errorf("unknown alphabet %q — want one of: %s", a, AlphabetNames())
	}
	if symbols && a != AlphabetHex {
		set += symbolChars
	}
	return set, nil
}

// ParseAlphabet turns a caller-supplied name into an Alphabet.
//
// Exported because two callers parse the same string — the API request and
// the CLI flag — and a name that one accepts and the other rejects is a
// request that fails for a reason its author cannot see. Matching is
// case-insensitive and whitespace-tolerant because the value arrives typed
// by a person as often as by a program.
func ParseAlphabet(s string) (Alphabet, error) {
	a := Alphabet(strings.ToLower(strings.TrimSpace(s)))
	if a == "" {
		return AlphabetReadable, nil
	}
	if _, ok := alphabets[a]; !ok {
		return "", fmt.Errorf("unknown alphabet %q — want one of: %s", s, AlphabetNames())
	}
	return a, nil
}

// AlphabetNames lists the accepted names, for an error message or a --help
// line. Order is the declaration order rather than map order, because a
// list that reshuffles between runs is a list nobody can read twice.
func AlphabetNames() string {
	names := make([]string, 0, len(alphabets))
	for _, a := range []Alphabet{AlphabetReadable, AlphabetAlnum, AlphabetHex, AlphabetBase64} {
		names = append(names, string(a))
	}
	return strings.Join(names, ", ")
}

// String renders the alphabet's name, so a response can say what it used
// without the caller re-deriving it.
func (a Alphabet) String() string {
	if a == "" {
		return string(AlphabetReadable)
	}
	return string(a)
}
