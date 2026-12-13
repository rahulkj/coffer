// Package crypto is the only place plaintext secret material exists outside a
// request, and the only place it is turned into bytes for storage.
//
// The scheme is envelope encryption:
//
//	master key ──wraps──► per-secret DEK ──encrypts──► payload
//
// Each secret gets its own random 32-byte data encryption key (DEK); the
// payload is AES-256-GCM under the DEK. The DEK wrap is post-quantum by
// default: a hybrid ML-KEM-1024 (FIPS 203) encapsulation plus AES-256-GCM
// under HKDF(sharedSecret ‖ masterKey), so opening a wrap requires both
// breaking ML-KEM-1024 and holding the symmetric master key — a
// harvest-now-decrypt-later adversary with a future quantum computer and
// a stolen database (but no master key) still gets nothing. Wraps written
// before this scheme (60-byte AES-GCM wraps) remain readable and are
// upgraded by Rewrap; Seal always writes the PQ form. A stolen database
// alone is therefore useless, and rotating the master key rewraps ~1.6KB
// per row instead of re-encrypting every payload.
//
// Both AES-GCM invocations take the secret's path as additional authenticated
// data (AAD). GCM authenticates the AAD, so a ciphertext moved to a different
// path fails to open — an attacker with write access to the database cannot
// swap the ciphertext of `/public/key` under `/private/key` and have a client
// happily decrypt it into the wrong slot. The path is not secret, so binding
// it costs nothing.
//
// The Ring is immutable after construction and safe for concurrent use.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// KeySize is AES-256.
	KeySize = 32
	// NonceSize is the GCM-standard 96-bit nonce.
	NonceSize = 12
	// LegacyWrappedDEKSize is the pre-PQ wrap: nonce + wrapped DEK + tag.
	LegacyWrappedDEKSize = NonceSize + KeySize + 16
	// PQWrappedDEKSize is the post-quantum hybrid wrap: version byte +
	// ML-KEM-1024 ciphertext + nonce + wrapped DEK + tag.
	PQWrappedDEKSize = 1 + 1568 + NonceSize + KeySize + 16
	// WrappedDEKSize is the wrap Seal writes today (the PQ form). Kept as
	// the canonical name; LegacyWrappedDEKSize stays readable forever.
	WrappedDEKSize = PQWrappedDEKSize

	// pqWrapVersion tags the PQ wrap format. Discrimination between the
	// legacy and PQ forms is by total length (60 vs 1629 are unambiguous);
	// the byte additionally versions the PQ construction itself.
	pqWrapVersion = 0x01
)

var (
	ErrKeySize     = errors.New("master key must be 32 bytes")
	ErrKeyID       = errors.New("key id is empty")
	ErrUnknownKey  = errors.New("no key with that id is configured")
	ErrCorruptDEK  = errors.New("wrapped data key is not the right length")
	ErrDecrypt     = errors.New("could not decrypt: wrong key, tampered data, or a ciphertext moved to another path")
	ErrNoActiveKey = errors.New("no active key configured")
)

// KeyID names a master key. It is stored beside every ciphertext so older
// keys can stay configured for reading while a newer one signs.
type KeyID = string

// keyEntry is one master key in every form the ring needs it: the raw
// bytes (HKDF inputs), the legacy AES-GCM AEAD, and the ML-KEM-1024
// keypair derived deterministically from the raw bytes — derivation, not
// storage, so COFFER_MASTER_KEY remains the only secret an operator holds.
type keyEntry struct {
	raw  []byte
	aead cipher.AEAD
	pqDK *mlkem.DecapsulationKey1024
	pqEK *mlkem.EncapsulationKey1024
}

// Ring holds the active master key and any older ones still needed to
// decrypt.
type Ring struct {
	activeID KeyID
	keys     map[KeyID]keyEntry
}

func entryFromBytes(raw []byte) (keyEntry, error) {
	block, err := aes.NewCipher(raw)
	if err != nil {
		return keyEntry{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return keyEntry{}, err
	}
	seed, err := hkdf.Key(sha256.New, raw, nil, "coffer/ml-kem-1024-seed/v1", 64)
	if err != nil {
		return keyEntry{}, err
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	zero(seed)
	if err != nil {
		return keyEntry{}, err
	}
	return keyEntry{raw: append([]byte(nil), raw...), aead: gcm, pqDK: dk, pqEK: dk.EncapsulationKey()}, nil
}

// PQWrapFormat names the wrap Seal writes, for health/advertising surfaces.
const PQWrapFormat = "ml-kem-1024-hybrid-v1"

// NewRing builds a Ring from a base64 active key and any older keys.
//
// old may be nil. Every key must decode to exactly KeySize bytes — a master
// key that is 31 bytes because of a truncated paste is refused at boot rather
// than failing on the first decrypt months later.
func NewRing(activeID KeyID, activeB64 string, old map[KeyID]string) (*Ring, error) {
	if activeID == "" {
		return nil, ErrKeyID
	}
	if activeB64 == "" {
		return nil, fmt.Errorf("%w: COFFER_MASTER_KEY is empty", ErrNoActiveKey)
	}
	activeRaw, err := decodeKey(activeB64)
	if err != nil {
		return nil, fmt.Errorf("active key %q: %w", activeID, err)
	}
	active, err := entryFromBytes(activeRaw)
	if err != nil {
		return nil, fmt.Errorf("active key %q: %w", activeID, err)
	}

	keys := map[KeyID]keyEntry{activeID: active}
	for id, b64 := range old {
		if id == "" {
			return nil, ErrKeyID
		}
		if id == activeID {
			// Listed as both active and old is a copy/paste in the config,
			// not a rotation. Accepting it silently would hide that the
			// operator believes they have two keys when they have one.
			return nil, fmt.Errorf("key %q is listed as both active and old", id)
		}
		raw, err := decodeKey(b64)
		if err != nil {
			return nil, fmt.Errorf("old key %q: %w", id, err)
		}
		entry, err := entryFromBytes(raw)
		if err != nil {
			return nil, fmt.Errorf("old key %q: %w", id, err)
		}
		keys[id] = entry
	}
	return &Ring{activeID: activeID, keys: keys}, nil
}

func decodeKey(b64 string) ([]byte, error) {
	// Several encodings are tried because `openssl rand -base64 32`, its raw
	// variant and a URL-safe one all differ in padding and alphabet, and a
	// key that will not decode has to name *why* so the operator can fix it.
	var decoded []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if decoded, err = enc.DecodeString(b64); err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("not valid base64: %w", err)
	}
	if len(decoded) != KeySize {
		return nil, fmt.Errorf("%w (got %d bytes; base64 of 32 bytes is 44 characters)", ErrKeySize, len(decoded))
	}
	// An all-zero key is what a placeholder, an uninitialised buffer or a
	// truncated Kubernetes Secret produces. It has no entropy and encrypts
	// nothing; accepting it would make the deployment look healthy while
	// every ciphertext was effectively public. Refuse it at boot.
	allZero := true
	for _, b := range decoded {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return nil, errors.New("key is all zero bytes — generate one with `keyring keygen`")
	}
	return decoded, nil
}

// GenerateKey returns a fresh base64 master key for COFFER_MASTER_KEY.
func GenerateKey() (string, error) {
	b, err := randomBytes(KeySize)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// ActiveID is the id new ciphertexts are written under.
func (r *Ring) ActiveID() KeyID { return r.activeID }

// Has reports whether a ciphertext written under id can be opened here.
func (r *Ring) Has(id KeyID) bool {
	_, ok := r.keys[id]
	return ok
}

// KeyIDs lists every configured key id, active first. For `keyring status`.
func (r *Ring) KeyIDs() []KeyID {
	out := make([]KeyID, 0, len(r.keys))
	out = append(out, r.activeID)
	for id := range r.keys {
		if id != r.activeID {
			out = append(out, id)
		}
	}
	return out
}

// Seal encrypts plaintext under a fresh DEK and wraps that DEK under the
// active master key.
//
// Returns the wrapped DEK (nonce || ciphertext), the payload nonce, and the
// payload ciphertext.
func (r *Ring) Seal(path string, plaintext []byte) (wrappedDEK, nonce, ciphertext []byte, err error) {
	dek, err := randomBytes(KeySize)
	if err != nil {
		return nil, nil, nil, err
	}
	defer zero(dek)

	dekGCM, err := newGCM(dek)
	if err != nil {
		return nil, nil, nil, err
	}
	active, err := r.entryFor(r.activeID)
	if err != nil {
		return nil, nil, nil, err
	}

	// Two independent seals, each with its own random nonce, each pinned to
	// the path and key id by the AAD — so neither layer can be replayed
	// against the other.
	//
	// The DEK is wrapped BY the master key (PQ-hybrid, see wrapDEK); the
	// payload is encrypted BY the DEK. Getting these the wrong way round
	// would encrypt the payload with the master key and leave the DEK in
	// clear, which is exactly the non-envelope this package exists to avoid.
	wrappedDEK, err = wrapDEK(active, r.activeID, path, dek)
	if err != nil {
		return nil, nil, nil, err
	}
	nonce, err = randomBytes(NonceSize)
	if err != nil {
		return nil, nil, nil, err
	}
	ciphertext = dekGCM.Seal(nil, nonce, plaintext, payloadAAD(path))
	return wrappedDEK, nonce, ciphertext, nil
}

// Open decrypts a payload, unwrapping its DEK with whichever configured key
// wrote it. Both wrap formats are accepted (legacy by length, PQ by
// length+version), so pre-PQ rows keep reading until Rewrap upgrades them.
func (r *Ring) Open(keyID KeyID, path string, wrappedDEK, nonce, ciphertext []byte) ([]byte, error) {
	entry, err := r.entryFor(keyID)
	if err != nil {
		return nil, err
	}
	dek, err := unwrapDEK(entry, keyID, path, wrappedDEK)
	if err != nil {
		return nil, err
	}
	defer zero(dek)

	dekGCM, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	return open(dekGCM, nonce, ciphertext, payloadAAD(path))
}

// Rewrap re-encrypts an existing DEK under the active key without touching
// the payload. This is the point of the envelope: rotating the master key
// rewrites the wrap per row instead of every payload.
//
// Returns the key id to store and the new wrapped DEK. A row already in PQ
// form under the active key is returned unchanged; a legacy-format row
// under the active key is upgraded in place (same key id, PQ wrap), so
// `cofferd rekey` can migrate a whole store to PQ wraps after upgrade.
func (r *Ring) Rewrap(oldKeyID KeyID, path string, wrappedDEK []byte) (KeyID, []byte, error) {
	if oldKeyID == r.activeID && isPQFormat(wrappedDEK) {
		return oldKeyID, wrappedDEK, nil
	}
	oldEntry, err := r.entryFor(oldKeyID)
	if err != nil {
		return "", nil, err
	}
	dek, err := unwrapDEK(oldEntry, oldKeyID, path, wrappedDEK)
	if err != nil {
		return "", nil, err
	}
	defer zero(dek)

	active, err := r.entryFor(r.activeID)
	if err != nil {
		return "", nil, err
	}
	// Re-wrap the same DEK under the active key: only the outer layer
	// changes, which is the entire reason the envelope exists.
	newWrapped, err := wrapDEK(active, r.activeID, path, dek)
	if err != nil {
		return "", nil, err
	}
	return r.activeID, newWrapped, nil
}

// entryFor returns a configured key's full entry, or ErrUnknownKey.
func (r *Ring) entryFor(keyID KeyID) (keyEntry, error) {
	if keyID == "" {
		return keyEntry{}, ErrKeyID
	}
	e, ok := r.keys[keyID]
	if !ok {
		return keyEntry{}, fmt.Errorf("%w: %s", ErrUnknownKey, keyID)
	}
	return e, nil
}

// isPQFormat reports whether wrapped is a PQ hybrid wrap. Length is the
// discriminator (60 legacy vs 1629 PQ — a legacy nonce whose first byte
// happens to be 0x01 is still 60 bytes and still legacy).
func isPQFormat(wrapped []byte) bool {
	return len(wrapped) == PQWrappedDEKSize && wrapped[0] == pqWrapVersion
}

// wrapDEK wraps dek for storage: ML-KEM-1024 encapsulation to the master
// key's derived encapsulation key, then AES-256-GCM under
// KEK = HKDF-SHA256(sharedSecret ‖ masterKey, "coffer/pqwrap/v1/"+keyID).
// Requiring both factors is the hybrid property: breaking ML-KEM alone
// (a future cryptanalytic surprise) still leaves the symmetric layer,
// and stealing the master key alone still leaves the KEM layer.
func wrapDEK(entry keyEntry, keyID, path string, dek []byte) ([]byte, error) {
	shared, kemCT := entry.pqEK.Encapsulate()
	kek, err := pqKEK(shared, entry.raw, keyID)
	if err != nil {
		return nil, err
	}
	defer zero(shared)
	defer zero(kek)
	gcm, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	sealed, err := seal(gcm, dek, pqAAD(path, keyID))
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+len(kemCT)+len(sealed))
	out = append(out, pqWrapVersion)
	out = append(out, kemCT...)
	out = append(out, sealed...)
	return out, nil
}

func pqKEK(shared, master []byte, keyID string) ([]byte, error) {
	secret := make([]byte, 0, len(shared)+len(master))
	secret = append(secret, shared...)
	secret = append(secret, master...)
	defer zero(secret)
	return hkdf.Key(sha256.New, secret, nil, "coffer/pqwrap/v1/"+keyID, KeySize)
}

func pqAAD(path, keyID string) []byte {
	b := make([]byte, 0, 32)
	b = append(b, "coffer/pqwrap/v1"...)
	b = append(b, aad(path, keyID)...)
	return b
}

// unwrapDEK recovers a DEK from either wrap format under a master key.
func unwrapDEK(entry keyEntry, keyID, path string, wrappedDEK []byte) ([]byte, error) {
	switch {
	case isPQFormat(wrappedDEK):
		kemCT := wrappedDEK[1 : 1+1568]
		rest := wrappedDEK[1+1568:]
		shared, err := entry.pqDK.Decapsulate(kemCT)
		if err != nil {
			return nil, ErrDecrypt
		}
		defer zero(shared)
		kek, err := pqKEK(shared, entry.raw, keyID)
		if err != nil {
			return nil, err
		}
		defer zero(kek)
		gcm, err := newGCM(kek)
		if err != nil {
			return nil, err
		}
		if len(rest) < NonceSize {
			return nil, ErrCorruptDEK
		}
		return open(gcm, rest[:NonceSize], rest[NonceSize:], pqAAD(path, keyID))
	case len(wrappedDEK) == LegacyWrappedDEKSize:
		return open(entry.aead, wrappedDEK[:NonceSize], wrappedDEK[NonceSize:], aad(path, keyID))
	default:
		return nil, fmt.Errorf("%w (got %d bytes, want %d legacy or %d PQ)", ErrCorruptDEK, len(wrappedDEK), LegacyWrappedDEKSize, PQWrappedDEKSize)
	}
}

// seal encrypts plaintext under g with a fresh random nonce and returns
// nonce || ciphertext.
//
// The nonce is random per write rather than derived from a counter: a
// predictable nonce under GCM is catastrophic, and a counter would also leak
// how many records exist.
func seal(g cipher.AEAD, plaintext, associated []byte) ([]byte, error) {
	nonce, err := randomBytes(g.NonceSize())
	if err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, plaintext, associated), nil
}

// open decrypts and maps every failure to ErrDecrypt, so a caller never
// distinguishes "wrong key" from "tampered" — that distinction is exactly
// what an attacker probing with modified ciphertexts is fishing for.
func open(g cipher.AEAD, nonce, ciphertext, associated []byte) ([]byte, error) {
	if len(nonce) != g.NonceSize() {
		return nil, ErrDecrypt
	}
	plain, err := g.Open(nil, nonce, ciphertext, associated)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// payloadAAD is the AAD for the payload layer: the path, and deliberately
// NOT the master key id.
//
// The two layers bind differently because they have different lifetimes. The
// wrapped DEK is re-created whenever the master key rotates, so binding it to
// the key id makes a wrapped DEK unusable under the wrong key — correct, since
// that binding is rewritten each rotation. The payload is NOT re-created on
// rotation; it stays byte-for-byte identical while only its outer wrapper
// changes. Binding it to the key id would therefore break every read the
// moment a rotation completed, and the failure would look like corruption
// rather than a bad AAD.
//
// Binding the payload to the path still gives the property that matters:
// a ciphertext cannot be moved to another path.
func payloadAAD(path string) []byte {
	b := make([]byte, 0, 16+len(path))
	b = append(b, "coffer/aad/v1"...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(path)))
	b = append(b, path...)
	return b
}

// aad is the AAD for the wrapped-DEK layer: path and key id together, so a
// wrapped DEK cannot be re-labelled as belonging to a different key.
// Length-prefixed so ("ab", "c") and ("a", "bc") cannot collide into the
// same bytes.
func aad(path, keyID string) []byte {
	b := make([]byte, 0, 16+len(path)+len(keyID))
	b = append(b, "coffer/aad/v1"...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(path)))
	b = append(b, path...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(keyID)))
	b = append(b, keyID...)
	return b
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// zero overwrites a key slice. Go does not guarantee the compiler will not
// elide this, and a copy of a secret already on the heap stays collectable
// either way — this is defense in depth, not a guarantee, and saying more
// would overstate it.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
