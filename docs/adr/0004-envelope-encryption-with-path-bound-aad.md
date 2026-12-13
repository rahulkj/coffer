# ADR 0004: Envelope encryption with path-bound AAD and key rotation

- **Status:** Accepted (amended by ADR 0014)
- **Date:** 2026-11-15
- **Amendment (2026-12-12):** the outer wrap is now PQ-hybrid
  (ML-KEM-1024 + AES-GCM) by default — see ADR 0014. The envelope shape,
  path-bound AAD, and rewrap-based rotation below are unchanged.

## Context

Coffer stores secrets in a database that may be copied, inspected, or compromised independently of the running service. The system must protect secret values at rest, support operational key rotation without re-encrypting every payload, and prevent ciphertext relocation/substitution attacks within the stored dataset.

## Decision

- Use **envelope encryption** (AES-256-GCM at both layers):
  - A **master key** wraps a per-secret **data encryption key (DEK)**.
  - The DEK encrypts the secret payload.
  - Each stored secret record includes wrapped DEK material and key identifier metadata needed for decryption/rewrap.
- Bind encryption context to the secret's **path** using **additional authenticated data (AAD)** in the relevant GCM operations so that ciphertext cannot be validly decrypted under a different path.
- Support key rotation by:
  - Configuring an active master key and optional old keys for decrypt/rewrap compatibility.
  - Allowing **rewrap** operations that re-encrypt only DEK wrappers (not payloads) when moving records to the active key.
  - Treating old keys as decrypt-only inputs (not used to mint new wrappers).
- Require master key material to be provided in the expected encoded form/size (e.g. base64 representing 32 bytes); reject invalid or weak key material at startup rather than failing later.

## Consequences

- **Positive:** Database compromise alone does not reveal plaintext without key material; per-secret DEKs limit blast radius and enable efficient rotation.
- **Positive:** Path-bound AAD prevents silent relocation/rebinding of ciphertext to another path within the store.
- **Positive:** Operational key rotation is practical because rewrap cost scales with wrapper size per record, not payload size.
- **Negative:** Correct AAD and key-id handling are mandatory invariants; mistakes can make historical data undecryptable.
- **Negative:** Key management (secure provisioning, rotation procedures, retention of old keys until rewrap completes) is an operational responsibility.
- **References:** `internal/crypto`, `.opencode/skills/coffer/references/data-plane.md`.
