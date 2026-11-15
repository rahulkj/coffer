# ADR 0008: Server-side secret generation and rotation semantics

- **Status:** Accepted
- **Date:** 2026-11-15

## Context

Coffer is often used to create credentials for services and automation. Generating secrets on the client and sending them to the server increases exposure (shell history, process args, logs, transcripts, transport visibility in intermediate tooling). At the same time, operators sometimes need controlled local generation for recovery/offline scenarios. Rotation must be safe and explicit to avoid accidental credential creation, metadata loss, or ambiguous audit trails.

## Decision

- Support **server-side generation** of secret values (passwords/tokens) via the API and `keyring` workflows so the value can be created without being supplied by the caller in the request.
  - Generated values are not returned by default; optional reveal behavior is explicit and separately auditable when a value is disclosed.
  - Generation targets an explicit path (provided in request body) and respects normal authorization and auditing.
- Enforce explicit conflict/intent semantics:
  - Generating into an existing secret is refused (conflict) rather than silently rotating, unless an explicit overwrite/rotation intent is expressed by the supported operation.
  - Overwrite/rotation operations must not create a secret at a non-existent path by typo; "replace" semantics require existence where applicable.
- Preserve important metadata across value replacement where appropriate (e.g. carry forward notes for generate/rotate flows when not re-specified), while keeping `PUT` behavior explicit and documented.
- Distinguish audit actions for creation vs rotation/replacement so operational questions ("was this created?" vs "was this replaced?") are answerable.
- Prefer **password/token generation on the server**; do **not** implement server-side private key/certificate material generation in the same trust boundary as master-key-protected secret storage (certificate issuance flows may be supported as explicit client/tooling operations with stored artifacts as appropriate).

## Consequences

- **Positive:** Reduces credential exposure by default; supports "mint without disclosure" workflows for machine secrets.
- **Positive:** Safer UX and automation behavior through explicit existence/conflict semantics and clearer audit trails.
- **Positive:** Metadata preservation avoids accidental loss of operational context during rotation.
- **Negative:** Some workflows require additional commands/flags (e.g. reveal/show, local generation fallback) and careful client/server capability handling.
- **Negative:** Rotation of structured/bundle secrets can have constraints (server cannot partially mutate unknown bundle fields without contract), requiring client-side assistance in specific cases.
- **References:** `API.md`, `internal/server/generate.go`, `internal/cli/cmd_passgen.go`, `internal/cli/cmd_secrets.go`, `internal/cli/cmd_transfer*.go`.
