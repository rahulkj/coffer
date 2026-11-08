package crypto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// twoKeys returns a ring with one active key and one retired key, the state
// a rotation is in halfway through.
func twoKeys(t *testing.T) *Ring {
	t.Helper()
	active, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	old, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRing("k2", active, map[KeyID]string{"k1": old})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSealOpenRoundTrip(t *testing.T) {
	r := twoKeys(t)
	secret := []byte("hunter2-correct-horse-battery")
	path := "/services/api/db/password"

	wrapped, nonce, ct, err := r.Seal(path, secret)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if len(wrapped) != WrappedDEKSize {
		t.Errorf("wrapped DEK = %d bytes, want %d", len(wrapped), WrappedDEKSize)
	}
	if len(nonce) != NonceSize {
		t.Errorf("nonce = %d bytes, want %d", len(nonce), NonceSize)
	}

	// Nothing anywhere may contain the plaintext. This is the assertion that
	// makes the package worth having: a seal that quietly stored the DEK or
	// the payload in the clear would still round-trip.
	for _, blob := range [][]byte{wrapped, nonce, ct} {
		if bytes.Contains(blob, secret) {
			t.Fatalf("plaintext appears in a stored component")
		}
	}

	got, err := r.Open(r.ActiveID(), path, wrapped, nonce, ct)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Errorf("got %q, want %q", got, secret)
	}
}

// A ciphertext must not open under a different path. This is what stops
// someone with write access to the database from moving the ciphertext of a
// low-value secret onto a high-value path and having a legitimate client
// decrypt it into the wrong slot.
func TestOpenRejectsMovedCiphertext(t *testing.T) {
	r := twoKeys(t)
	wrapped, nonce, ct, err := r.Seal("/public/key", []byte("ssh-rsa AAAA"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Open(r.ActiveID(), "/private/key", wrapped, nonce, ct); !errors.Is(err, ErrDecrypt) {
		t.Errorf("moved ciphertext: err = %v, want ErrDecrypt", err)
	}
}

// A tampered payload must not open. GCM's tag is what makes this
// automatic, but the test exists because a refactor that swapped in a
// stream cipher would otherwise pass every other test here.
func TestOpenRejectsTamperedPayload(t *testing.T) {
	r := twoKeys(t)
	path := "/a/b"
	wrapped, nonce, ct, err := r.Seal(path, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}

	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0x01
	if _, err := r.Open(r.ActiveID(), path, wrapped, nonce, tampered); !errors.Is(err, ErrDecrypt) {
		t.Errorf("tampered payload: err = %v, want ErrDecrypt", err)
	}

	// Flipping a byte of the wrapped DEK must fail the same way, and must
	// not leak a different error that would tell an attacker which layer
	// they hit.
	tamperedDEK := append([]byte(nil), wrapped...)
	tamperedDEK[NonceSize] ^= 0x01
	if _, err := r.Open(r.ActiveID(), path, tamperedDEK, nonce, ct); !errors.Is(err, ErrDecrypt) {
		t.Errorf("tampered DEK: err = %v, want ErrDecrypt", err)
	}
}

// A ciphertext written under a retired key stays readable while that key is
// configured, and stops being readable once it is removed. That second half
// is the point: forgetting to drop the old key is how a "rotated" key stays
// live forever.
func TestRetiredKeyStillReads(t *testing.T) {
	old, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// Build k1, seal under it.
	r1, err := NewRing("k1", old, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := "/db/password"
	wrapped, nonce, ct, err := r1.Seal(path, []byte("old-value"))
	if err != nil {
		t.Fatal(err)
	}

	// Rotate: k2 active, k1 retained for reading.
	active, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := NewRing("k2", active, map[KeyID]string{"k1": old})
	if err != nil {
		t.Fatal(err)
	}
	got, err := rotated.Open("k1", path, wrapped, nonce, ct)
	if err != nil {
		t.Fatalf("read under retired key: %v", err)
	}
	if string(got) != "old-value" {
		t.Errorf("got %q, want %q", got, "old-value")
	}

	// Drop k1 entirely: the ciphertext must stop opening, loudly enough to
	// name the missing key rather than a generic decrypt failure.
	bare, err := NewRing("k2", active, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bare.Open("k1", path, wrapped, nonce, ct); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("dropped key: err = %v, want ErrUnknownKey", err)
	}
}

// Rewrap must leave the payload readable and change only the outer layer.
// The DEK is deliberately NOT regenerated — that would be a re-encryption,
// and the whole reason for the envelope is that rotation does not touch
// every payload.
func TestRewrapChangesKeyIDOnly(t *testing.T) {
	old, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	r1, err := NewRing("k1", old, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := "/services/token"
	wrapped, nonce, ct, err := r1.Seal(path, []byte("tok_abc123"))
	if err != nil {
		t.Fatal(err)
	}

	active, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := NewRing("k2", active, map[KeyID]string{"k1": old})
	if err != nil {
		t.Fatal(err)
	}

	newID, newWrapped, err := rotated.Rewrap("k1", path, wrapped)
	if err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
	if newID != "k2" {
		t.Errorf("key id = %q, want k2", newID)
	}
	if len(newWrapped) != WrappedDEKSize {
		t.Errorf("rewrapped DEK = %d bytes, want %d", len(newWrapped), WrappedDEKSize)
	}
	if bytes.Equal(newWrapped, wrapped) {
		t.Error("wrapped DEK is unchanged — rotation did nothing")
	}

	// The payload column is untouched, so it must open against the new DEK
	// wrapper without being re-encrypted.
	got, err := rotated.Open(newID, path, newWrapped, nonce, ct)
	if err != nil {
		t.Fatalf("open after rewrap: %v", err)
	}
	if string(got) != "tok_abc123" {
		t.Errorf("got %q, want %q", got, "tok_abc123")
	}

	// Rewrapping something already on the active key is a no-op.
	id, same, err := rotated.Rewrap("k2", path, newWrapped)
	if err != nil {
		t.Fatalf("Rewrap idempotent: %v", err)
	}
	if id != "k2" || !bytes.Equal(same, newWrapped) {
		t.Error("rewrap of the active key should return the row unchanged")
	}
}

// Two writes of the same value must produce different ciphertext. Identical
// ciphertext across records reveals that two secrets are equal, which for
// something like a shared API token is itself a disclosure.
func TestSealIsNotDeterministic(t *testing.T) {
	r := twoKeys(t)
	path := "/a/b"
	w1, n1, c1, err := r.Seal(path, []byte("same"))
	if err != nil {
		t.Fatal(err)
	}
	w2, n2, c2, err := r.Seal(path, []byte("same"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(c1, c2) && bytes.Equal(n1, n2) {
		t.Error("two seals of the same value produced identical ciphertext and nonce")
	}
	if bytes.Equal(w1, w2) {
		t.Error("two seals produced the same wrapped DEK")
	}
}

func TestEmptyValueRoundTrips(t *testing.T) {
	r := twoKeys(t)
	path := "/a/b"
	wrapped, nonce, ct, err := r.Seal(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Open(r.ActiveID(), path, wrapped, nonce, ct)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("got %d bytes, want 0", len(got))
	}
}

func TestNewRingRejectsBadKeys(t *testing.T) {
	good, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, id, key string
		want          error
	}{
		{"empty id", "", good, ErrKeyID},
		{"empty key", "k1", "", ErrNoActiveKey},
		{"not base64", "k1", "!!!not base64!!!", nil},
		{"too short", "k1", base64Of(t, KeySize-1), ErrKeySize},
		{"too long", "k1", base64Of(t, KeySize+1), ErrKeySize},
		{"not 32 bytes", "k1", "AAAAAAAA", ErrKeySize}, // 6 bytes
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewRing(tc.id, tc.key, nil)
			if err == nil {
				t.Fatal("NewRing accepted a bad key")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// base64Of returns base64 of n zero bytes, so the size cases are derived
// rather than hand-counted. The original hand-written fixture for "31 bytes"
// was in fact 32 bytes and the case never fired.
func base64Of(t *testing.T, n int) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(make([]byte, n))
}

// A key listed twice would mean the operator thinks they have two keys and
// has one. Refusing at boot is the only moment that mistake is cheap to fix.
func TestNewRingRejectsDuplicateKeyID(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewRing("k1", k, map[KeyID]string{"k1": k})
	if err == nil {
		t.Fatal("NewRing accepted the active key also listed as old")
	}
	if !strings.Contains(err.Error(), "both active and old") {
		t.Errorf("err = %v, want it to name the duplicate", err)
	}
}

// Every configured key id is reported, so `keyring status` can show which
// keys a server still accepts.
func TestKeyIDs(t *testing.T) {
	r := twoKeys(t)
	ids := r.KeyIDs()
	if len(ids) != 2 || ids[0] != "k2" {
		t.Errorf("KeyIDs = %v, want k2 first and one other", ids)
	}
	if !r.Has("k1") || r.Has("k3") {
		t.Error("Has does not reflect the configured set")
	}
}

func TestGenerateKeyIs32Bytes(t *testing.T) {
	for i := 0; i < 5; i++ {
		k, err := GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewRing("k1", k, nil); err != nil {
			t.Fatalf("generated key rejected: %v", err)
		}
	}
	// Two calls must not collide; a fixed key here would be the worst bug
	// this package could have.
	a, _ := GenerateKey()
	b, _ := GenerateKey()
	if a == b {
		t.Error("GenerateKey returned the same value twice")
	}
}

// The AAD is length-prefixed so that splitting the path differently cannot
// produce the same bytes. If it could, two different path/key pairs would
// authenticate identically.
func TestAADLengthPrefixing(t *testing.T) {
	if !bytes.Equal(aad("ab", "c"), aad("ab", "c")) {
		t.Error("aad is not stable for equal inputs")
	}
	if bytes.Equal(aad("ab", "c"), aad("a", "bc")) {
		t.Error("aad collides across a path/key split")
	}
	if bytes.Equal(aad("/a", "k1"), aad("/a", "k2")) {
		t.Error("aad does not distinguish key ids")
	}
}

// An all-zero key comes from a placeholder or an uninitialised Secret. It has
// no entropy, so the server must refuse to start rather than encrypt under it.
func TestNewRingRejectsAllZeroKey(t *testing.T) {
	zero := base64.StdEncoding.EncodeToString(make([]byte, KeySize))
	if _, err := NewRing("k1", zero, nil); err == nil {
		t.Fatal("NewRing accepted an all-zero key")
	}
}
