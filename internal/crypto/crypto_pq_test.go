package crypto

import (
	"bytes"
	"testing"
)

// legacySeal builds a pre-PQ wrapped DEK exactly as the old code did:
// AES-GCM(master, dek, aad(path,keyID)) with a random nonce prefix. It
// exists so the compat path is tested against the real old format, not a
// recollection of it.
func legacySeal(t *testing.T, r *Ring, keyID, path string, plaintext []byte) (wrapped, nonce, ct []byte) {
	t.Helper()
	entry, err := r.entryFor(keyID)
	if err != nil {
		t.Fatal(err)
	}
	dek, err := randomBytes(KeySize)
	if err != nil {
		t.Fatal(err)
	}
	dekGCM, err := newGCM(dek)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err = seal(entry.aead, dek, aad(path, keyID))
	if err != nil {
		t.Fatal(err)
	}
	nonce, err = randomBytes(NonceSize)
	if err != nil {
		t.Fatal(err)
	}
	ct = dekGCM.Seal(nil, nonce, plaintext, payloadAAD(path))
	return wrapped, nonce, ct
}

func TestSealWritesPQHybridWrap(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRing("k1", key, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, nonce, ct, err := r.Seal("/pq/item", []byte("quantum-era secret"))
	if err != nil {
		t.Fatal(err)
	}
	if len(wrapped) != PQWrappedDEKSize {
		t.Errorf("wrapped = %d bytes, want PQ size %d", len(wrapped), PQWrappedDEKSize)
	}
	if len(wrapped) == 0 || wrapped[0] != pqWrapVersion {
		t.Errorf("wrapped[0] = %v, want PQ version byte %d", wrapped[:1], pqWrapVersion)
	}
	if !isPQFormat(wrapped) {
		t.Error("isPQFormat = false for a fresh Seal")
	}
	got, err := r.Open("k1", "/pq/item", wrapped, nonce, ct)
	if err != nil {
		t.Fatalf("open PQ wrap: %v", err)
	}
	if string(got) != "quantum-era secret" {
		t.Errorf("got %q", got)
	}

	// A ring built from the same master key bytes derives the same
	// ML-KEM keypair and opens it — derivation is deterministic.
	r2, err := NewRing("k1", key, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r2.Open("k1", "/pq/item", wrapped, nonce, ct); err != nil {
		t.Errorf("derived-keypair ring open: %v", err)
	}

	// Wrong master key (same id) cannot decapsulate into a usable KEK.
	other, _ := GenerateKey()
	r3, _ := NewRing("k1", other, nil)
	if _, err := r3.Open("k1", "/pq/item", wrapped, nonce, ct); err == nil {
		t.Error("open with wrong master key succeeded")
	}
	// Moved path still fails (AAD binding survived the format change).
	if _, err := r.Open("k1", "/pq/other", wrapped, nonce, ct); err == nil {
		t.Error("open under a different path succeeded")
	}
}

func TestLegacyWrapStillOpensAndUpgrades(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRing("k1", key, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, nonce, ct := legacySeal(t, r, "k1", "/legacy/item", []byte("old format"))
	if len(wrapped) != LegacyWrappedDEKSize {
		t.Fatalf("legacy fixture = %d bytes, want %d", len(wrapped), LegacyWrappedDEKSize)
	}
	if isPQFormat(wrapped) {
		t.Fatal("legacy fixture classified as PQ (length discrimination broken)")
	}
	got, err := r.Open("k1", "/legacy/item", wrapped, nonce, ct)
	if err != nil || string(got) != "old format" {
		t.Fatalf("legacy open = %q, %v", got, err)
	}

	// Rewrap under the SAME active key upgrades the format in place.
	id, upgraded, err := r.Rewrap("k1", "/legacy/item", wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if id != "k1" || len(upgraded) != PQWrappedDEKSize {
		t.Fatalf("upgrade = id %q len %d, want k1/%d", id, len(upgraded), PQWrappedDEKSize)
	}
	got, err = r.Open("k1", "/legacy/item", upgraded, nonce, ct)
	if err != nil || string(got) != "old format" {
		t.Fatalf("open after upgrade = %q, %v", got, err)
	}
	// Second rewrap is a byte-identical no-op.
	_, again, err := r.Rewrap("k1", "/legacy/item", upgraded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, upgraded) {
		t.Error("rewrap of a current PQ wrap changed bytes")
	}
}

func TestPQWrapTamperFails(t *testing.T) {
	key, _ := GenerateKey()
	r, err := NewRing("k1", key, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, nonce, ct, err := r.Seal("/pq/tamper", []byte("v"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		mut  func([]byte) []byte
	}{
		{"kem ciphertext byte", func(b []byte) []byte { b[100] ^= 0xff; return b }},
		{"wrapped dek byte", func(b []byte) []byte { b[len(b)-1] ^= 0xff; return b }},
		{"version byte", func(b []byte) []byte { b[0] = 0x02; return b }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mut := append([]byte(nil), wrapped...)
			if _, err := r.Open("k1", "/pq/tamper", tc.mut(mut), nonce, ct); err == nil {
				t.Error("tampered PQ wrap opened successfully")
			}
		})
	}
}
