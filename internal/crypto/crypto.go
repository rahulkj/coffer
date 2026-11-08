// Package crypto is the only place plaintext secret material exists outside a
// request, and the only place it is turned into bytes for storage.
//
// The scheme is envelope encryption, AES-256-GCM at both layers:
//
//	master key ──wraps──► per-secret DEK ──encrypts──► payload
//
// Each secret gets its own random 32-byte data encryption key (DEK). The DEK
// is wrapped with one of the server's master keys; the payload is encrypted
// with the DEK. A stolen database alone is therefore useless, and rotating
// the master key rewraps 60 bytes per row instead of re-encrypting every
// payload.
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
	"crypto/rand"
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
	// WrappedDEKSize is nonce + wrapped DEK + GCM tag.
	WrappedDEKSize = NonceSize + KeySize + 16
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

// Ring holds the active master key and any older ones still needed to
// decrypt.
type Ring struct {
	activeID KeyID
	keys     map[KeyID]cipher.AEAD
}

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
	active, err := gcmFromB64(activeB64)
	if err != nil {
		return nil, fmt.Errorf("active key %q: %w", activeID, err)
	}

	keys := map[KeyID]cipher.AEAD{activeID: active}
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
		g, err := gcmFromB64(b64)
		if err != nil {
			return nil, fmt.Errorf("old key %q: %w", id, err)
		}
		keys[id] = g
	}
	return &Ring{activeID: activeID, keys: keys}, nil
}

func gcmFromB64(b64 string) (cipher.AEAD, error) {
	key, err := decodeKey(b64)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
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
	masterGCM, err := r.aeadFor(r.activeID)
	if err != nil {
		return nil, nil, nil, err
	}

	// Two independent seals, each with its own random nonce, each pinned to
	// the path and key id by the AAD — so neither layer can be replayed
	// against the other.
	//
	// The DEK is wrapped BY the master key; the payload is encrypted BY the
	// DEK. Getting these the wrong way round would encrypt the payload with
	// the master key and leave the DEK in clear, which is exactly the
	// non-envelope this package exists to avoid.
	wrappedDEK, err = seal(masterGCM, dek, aad(path, r.activeID))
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
// wrote it.
func (r *Ring) Open(keyID KeyID, path string, wrappedDEK, nonce, ciphertext []byte) ([]byte, error) {
	gcm, err := r.aeadFor(keyID)
	if err != nil {
		return nil, err
	}
	dek, err := unwrapDEK(gcm, path, keyID, wrappedDEK)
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
// rewrites WrappedDEKSize bytes per row instead of every payload.
//
// Returns the key id to store and the new wrapped DEK. A row already under
// the active key is returned unchanged.
func (r *Ring) Rewrap(oldKeyID KeyID, path string, wrappedDEK []byte) (KeyID, []byte, error) {
	if oldKeyID == r.activeID {
		return oldKeyID, wrappedDEK, nil
	}
	oldGCM, err := r.aeadFor(oldKeyID)
	if err != nil {
		return "", nil, err
	}
	dek, err := unwrapDEK(oldGCM, path, oldKeyID, wrappedDEK)
	if err != nil {
		return "", nil, err
	}
	defer zero(dek)

	activeGCM, err := r.aeadFor(r.activeID)
	if err != nil {
		return "", nil, err
	}
	// Re-wrap the same DEK under the new master key: only the outer layer
	// changes, which is the entire reason the envelope exists.
	newWrapped, err := seal(activeGCM, dek, aad(path, r.activeID))
	if err != nil {
		return "", nil, err
	}
	return r.activeID, newWrapped, nil
}

// aeadFor returns the AEAD for a configured key, or ErrUnknownKey.
func (r *Ring) aeadFor(keyID KeyID) (cipher.AEAD, error) {
	if keyID == "" {
		return nil, ErrKeyID
	}
	gcm, ok := r.keys[keyID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownKey, keyID)
	}
	return gcm, nil
}

// unwrapDEK recovers a DEK from nonce || ciphertext under a master key.
func unwrapDEK(master cipher.AEAD, path, keyID string, wrappedDEK []byte) ([]byte, error) {
	if len(wrappedDEK) != WrappedDEKSize {
		return nil, fmt.Errorf("%w (got %d, want %d)", ErrCorruptDEK, len(wrappedDEK), WrappedDEKSize)
	}
	return open(master, wrappedDEK[:NonceSize], wrappedDEK[NonceSize:], aad(path, keyID))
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
