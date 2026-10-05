package rng

import (
	"strings"
	"testing"
)

func TestPasswordHonoursLength(t *testing.T) {
	for _, n := range []int{MinLength, 13, 24, 64, 128, MaxLength} {
		got, err := Password(Options{Length: n})
		if err != nil {
			t.Fatalf("Password(length=%d) = %v", n, err)
		}
		if len(got) != n {
			t.Errorf("Password(length=%d) returned %d characters", n, len(got))
		}
	}
}

func TestPasswordDefaultsTo24Readable(t *testing.T) {
	// Asserted as a property of the zero Options rather than by reading the
	// constant, so a change to DefaultLength that is deliberate still fails
	// here — which is the point. The bootstrap admin's password is generated
	// with stated parameters, but everything a person runs by hand uses this
	// default, and "what does keyring passgen print" must have one answer.
	got, err := Password(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != DefaultLength {
		t.Errorf("Password(zero options) = %d chars, want DefaultLength (%d)", len(got), DefaultLength)
	}
	for _, b := range []byte(got) {
		if !strings.ContainsRune(string(alphabets[AlphabetReadable]), rune(b)) {
			t.Errorf("Password(zero options) = %q, contains %q which is not in the readable alphabet", got, b)
		}
	}
}

func TestLengthBounds(t *testing.T) {
	// Below the floor and above the ceiling are both refused. The floor is
	// not "a preference": a generated credential shorter than 12 characters
	// is short whatever it is for, and generating one on request would be the
	// store handing out something it would refuse if a person had typed it.
	if _, err := Password(Options{Length: MinLength - 1}); err == nil {
		t.Errorf("Password(length=%d) was accepted, want a refusal", MinLength-1)
	}
	if _, err := Password(Options{Length: 0 - 1}); err == nil {
		t.Error("Password(length=-1) was accepted, want a refusal")
	}
	if _, err := Password(Options{Length: MaxLength + 1}); err == nil {
		t.Errorf("Password(length=%d) was accepted, want a refusal", MaxLength+1)
	}
	// The messages must say which limit was hit, since a caller that got this
	// wrong needs to change one number rather than guess at a policy.
	_, err := Password(Options{Length: 3})
	if err == nil || !strings.Contains(err.Error(), "12") {
		t.Errorf("short-length error = %v, want it to name the 12-character minimum", err)
	}
	_, err = Password(Options{Length: 99999})
	if err == nil || !strings.Contains(err.Error(), "1024") {
		t.Errorf("long-length error = %v, want it to name the 1024-character maximum", err)
	}
}

func TestAlphabetsProduceOnlyTheirOwnCharacters(t *testing.T) {
	cases := []struct {
		alphabet Alphabet
		want     string
	}{
		{AlphabetReadable, alphabets[AlphabetReadable]},
		{AlphabetAlnum, alphabets[AlphabetAlnum]},
		{AlphabetHex, alphabets[AlphabetHex]},
		{AlphabetBase64, alphabets[AlphabetBase64]},
	}
	for _, tc := range cases {
		t.Run(string(tc.alphabet), func(t *testing.T) {
			got, err := Password(Options{Length: 400, Alphabet: tc.alphabet})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range got {
				if !strings.ContainsRune(tc.want, r) {
					t.Fatalf("Password(%s) produced %q, which is not in that set", tc.alphabet, r)
				}
			}
		})
	}
}

// hex is the alphabet a caller reaches for when something validates the
// output against a pattern, so a single character outside it makes the secret
// unusable. Pinned separately from the table above because it is the one set
// where a wrong answer is silent — a mixed-case hex string passes every check
// a person does by eye.
func TestHexIsHex(t *testing.T) {
	got, err := Password(Options{Length: 256, Alphabet: AlphabetHex})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		if !strings.ContainsRune("0123456789abcdef", r) {
			t.Fatalf("Password(hex) produced %q, which is not a lowercase hex digit", r)
		}
	}
}

// The base64 set is the URL-safe one. Standard base64's `+` and `/` are
// exactly the two characters a query string or a path segment mangles, and a
// secret that has to be escaped on the way into the system it is for is one
// that will arrive wrong.
func TestBase64IsURLSafe(t *testing.T) {
	got, err := Password(Options{Length: 512, Alphabet: AlphabetBase64})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		if r == '+' || r == '/' || r == '=' {
			t.Fatalf("Password(base64) produced %q, which is not URL-safe", r)
		}
	}
}

func TestSymbols(t *testing.T) {
	got, err := Password(Options{Length: 400, Symbols: true})
	if err != nil {
		t.Fatal(err)
	}
	var sawSymbol bool
	for _, r := range got {
		if strings.ContainsRune(symbolChars, r) {
			sawSymbol = true
			continue
		}
		if !strings.ContainsRune(alphabets[AlphabetReadable], r) {
			t.Fatalf("Password(symbols) produced %q, which is in neither the base set nor symbolChars", r)
		}
	}
	if !sawSymbol {
		t.Error("Password(symbols, 400) contained no punctuation at all — 1-in-46-million is unlikely, not impossible")
	}
}

// hex plus punctuation is not hex. Silently ignoring --symbols here would
// produce a value the caller's validator rejects, and the failure would be at
// the far end of whatever system asked for the hex in the first place.
func TestSymbolsDoNotApplyToHex(t *testing.T) {
	got, err := Password(Options{Length: 200, Alphabet: AlphabetHex, Symbols: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		if !strings.ContainsRune(alphabets[AlphabetHex], r) {
			t.Fatalf("Password(hex, symbols) produced %q — hex stays hex or it is not hex", r)
		}
	}
}

func TestParseAlphabet(t *testing.T) {
	for _, in := range []string{"", "  ", "readable", "READABLE", " hex ", "Alnum", "base64"} {
		if _, err := ParseAlphabet(in); err != nil {
			t.Errorf("ParseAlphabet(%q) = %v, want nil", in, err)
		}
	}
	_, err := ParseAlphabet("hexo")
	if err == nil {
		t.Fatal("ParseAlphabet(\"hexo\") was accepted")
	}
	// The error lists the real names. A message that says only "invalid" makes
	// a caller read the source to find out what the options were.
	for _, want := range []string{"readable", "alnum", "hex", "base64"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("ParseAlphabet error %q does not name %q", err, want)
		}
	}
}

// The whole point of the generator is that two calls differ. This is the
// cheapest possible assertion of it and the one that would catch a
// regression to a seeded or constant source, which every other test here
// would happily pass.
func TestPasswordsAreNotRepeated(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		got, err := Password(Options{Length: 32})
		if err != nil {
			t.Fatal(err)
		}
		if seen[got] {
			t.Fatalf("Password returned the same value twice: %q", got)
		}
		seen[got] = true
	}
}

// Every character of the readable set should actually be reachable. A
// character that is in the alphabet string but unreachable — a typo'd index
// range in chars() — shrinks the key space silently, and the only symptom is
// a store slightly weaker than its documentation claims.
func TestEveryAlphabetCharacterIsReachable(t *testing.T) {
	for _, a := range []Alphabet{AlphabetReadable, AlphabetAlnum, AlphabetHex, AlphabetBase64} {
		seen := map[rune]bool{}
		for i := 0; i < 4000; i++ {
			got, err := Password(Options{Length: 24, Alphabet: a})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range got {
				seen[r] = true
			}
		}
		for _, r := range alphabets[a] {
			if !seen[r] {
				t.Errorf("alphabet %s: %q never appeared in 96000 characters — it is unreachable", a, r)
			}
		}
	}
}

func TestUnknownAlphabetIsRefused(t *testing.T) {
	_, err := Password(Options{Alphabet: "rot13"})
	if err == nil {
		t.Fatal("Password accepted an unknown alphabet")
	}
	if !strings.Contains(err.Error(), "rot13") {
		t.Errorf("error %q does not name the alphabet that was asked for", err)
	}
}
