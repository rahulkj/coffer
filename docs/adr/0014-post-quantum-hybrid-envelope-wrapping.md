# ADR 0014: Post-quantum hybrid envelope wrapping by default

- **Status:** Accepted
- **Date:** 2026-12-12
- **Amends:** ADR 0004 (envelope encryption with path-bound AAD)

## Context

The envelope wrap was AES-256-GCM under the symmetric master key alone.
AES-256 itself retains ~128-bit security against Grover's algorithm, so
payloads were never the weak link — but a harvest-now-decrypt-later
adversary who records wrapped DEKs today and later obtains the master
key (rotation leak, operator mistake, insider) could unwrap them with a
sufficiently capable quantum computer, retroactively exposing every
secret ever stored. NIST's post-quantum KEM standard, ML-KEM (FIPS 203),
is available in the Go standard library (`crypto/mlkem`), making a
hybrid wrap cheap to adopt without new dependencies.

## Decision

- **Every new DEK wrap is PQ-hybrid by default:** ML-KEM-1024
  encapsulation to a keypair deterministically derived (HKDF-SHA256,
  64-byte seed) from the master key, then AES-256-GCM under
  `KEK = HKDF-SHA256(sharedSecret ‖ masterKey, "coffer/pqwrap/v1/"+keyID)`.
  Opening a wrap requires *both* breaking ML-KEM-1024 *and* holding the
  master key — either factor alone suffices for nothing.
- Wrap format is versioned and length-discriminated: legacy 60-byte
  AES wraps still open (length 60), PQ wraps are 1629 bytes with a `0x01`
  version byte. `Seal` always writes PQ; `Rewrap` upgrades legacy wraps
  in place (including under the same active key), so `cofferd rekey`
  migrates a whole store.
- Payload encryption is unchanged (AES-256-GCM under the per-secret DEK,
  path-bound AAD): 256-bit symmetric keys already sit at the 128-bit
  post-quantum security level NIST targets for long-term secrecy.
- This is a cryptographic posture, advertised as such (`pq_wrap` on
  `/healthz`, docs): it is **not** a formal certification. Ed25519
  transit signatures remain classical cryptography (Shor-vulnerable)
  until ML-DSA is usable from the standard library; symmetric transit
  encryption and the envelope are PQ-default.

## Consequences

- **Positive:** Stored secrets gain harvest-now-decrypt-later resistance
  at the wrap layer with zero operator action and zero new secrets to
  manage — the existing 32-byte master key deterministically derives
  the KEM keypair.
- **Negative:** Wraps grow 60 B → ~1.6 KB per row (storage and rekey
  bandwidth), and pre-upgrade binaries cannot read PQ-wrapped rows —
  rolling upgrades must drain old replicas before new writes rely on
  them (the usual mixed-version caveat, now cryptographic).
- **Negative:** Deterministic derivation means the ML-KEM secret key is
  exactly as protected as the master key — which is the same secret it
  already had to trust. No additional exposure, no additional custody.
- **References:** `internal/crypto` (`wrapDEK`, `unwrapDEK`, `pqKEK`),
  `crypto/mlkem` (FIPS 203), ADR 0004, ADR 0015 (transit keys ride the
  same envelope).
