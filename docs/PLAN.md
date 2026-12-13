# Coffer ADR Plan

## Objective

Establish and maintain a complete, accurate set of Architecture Decision Records (ADRs) for Coffer so key security, architecture, API, and operational decisions are discoverable and reviewable.

## Current baseline (completed)

- [x] Analyzed repository structure and primary components:
  - Server/CLI entrypoints: `cmd/cofferd`, `cmd/keyring`
  - Core packages: `internal/server`, `internal/store`, `internal/crypto`, `internal/auth`, `internal/paths`, `internal/cli`, `internal/credtype`, `internal/rng`
  - API/docs: `README.md`, `API.md`, `docs/API.md`
  - Delivery: `Dockerfile`, `k8s/`, `ci/`, `.github/workflows/deploy.yml`, `Formula/`
- [x] Created ADR workspace and index: `docs/adr/README.md`
- [x] Authored initial ADR set covering major project decisions:
  - `0001` Record architecture decisions
  - `0002` Go monorepo with `cofferd` and `keyring` binaries
  - `0003` Single SQL store supporting Postgres and SQLite
  - `0004` Envelope encryption with path-bound AAD and key rotation
  - `0005` Strict hierarchical secret paths and segment alphabet
  - `0006` Authorization by prefix grants and personal namespaces
  - `0007` HTTP API conventions and no bulk endpoints
  - `0008` Server-side secret generation and rotation semantics
  - `0009` Typed credentials, secret versioning, and audit logging
  - `0010` Authentication, bootstrap, and credential hardening
  - `0011` Deployment, packaging, and release strategy
  - `0012` Namespaces as first-segment tenants over prefix grants (amends `0006`)
  - `0013` Named, namespace-scoped API tokens (amends `0010`)
  - `0014` Post-quantum hybrid envelope wrapping by default (amends `0004`)
  - `0015` Transit engine, leases, and dynamic credentials

## Phase 1 — Review and validation (short term)

**Goal:** Ensure ADRs accurately reflect implemented behavior and team intent.

1. **Technical review**
   - Have maintainers review ADRs `0003`–`0011` against current code and operational practice.
   - Confirm wording for sensitive invariants (AAD/path binding, grant precedence, bootstrap-once, token handling, audit guarantees, no-bulk policy).
2. **Cross-reference pass**
   - Add/adjust links from ADRs to canonical sources (`README.md`, `API.md`, skill references, key packages) where helpful.
   - Avoid duplicating volatile details (exact flags/schemas/examples) inside ADRs.
3. **Terminology consistency**
   - Align ADR language with API/CLI terminology (roles, grants, secret types, actions, endpoints).
4. **Acceptance criteria**
   - Each ADR marked `Accepted` is confirmed by maintainers or revised.
   - No ADR contradicts `API.md`, server behavior, or deployment pipeline docs.

## Phase 2 — Gap analysis and follow-up ADRs (as needed)

**Goal:** Capture additional significant decisions not fully covered by the initial set.

Potential follow-up ADR candidates (create only if/when decisions are explicit and stable):
- **Observability/metrics contract:** exposure, auth model, cardinality/label policy, and operational expectations.
- **Backup/restore and disaster recovery posture:** DB/key material handling, restore procedures, and operational responsibilities.
- **Secret retention/version lifecycle:** version retention limits, pruning/compaction policy (if introduced), and audit retention.
- **Multi-tenancy/namespacing evolution:** done — ADR 0012 (first-segment namespaces + membership ceiling). Per-namespace master keys / storage-column namespaces remain candidates only if isolation requirements outgrow the shared-tree model.
- **Threat model & security boundaries:** explicit trust boundaries, attacker assumptions, and non-goals.
- **Compatibility/deprecation policy:** API/CLI/config compatibility guarantees and migration strategy.

## Phase 3 — Governance and maintenance (ongoing)

**Goal:** Keep ADRs current as the system evolves.

1. **Definition of done for architectural changes**
   - Any PR/change that alters security-critical behavior, API contracts, storage/crypto semantics, authz, or CI/release/deploy behavior must include an ADR update (new ADR or amendment/supersession).
2. **Supersession process**
   - Do not delete historical decisions; mark ADRs `Superseded` and link to replacements.
   - Record date/context for why the decision changed.
3. **Periodic audit**
   - Quarterly (or before major releases): review ADR index for drift against implementation and docs.
   - Verify high-risk ADRs (`0004`, `0005`, `0006`, `0007`, `0008`, `0010`, `0011`) remain accurate.
4. **Ownership**
   - Assign ADR stewardship to maintainers/reviewers of affected areas (crypto/store/server/cli/ops).
   - Require ADR review for changes touching those domains.

## Suggested execution timeline

| Timeframe | Actions | Output |
| --- | --- | --- |
| Week 1 | Maintainer review of ADRs 0001–0011; fix inaccuracies | Validated baseline ADR set |
| Week 2 | Cross-reference/wording cleanup; identify gaps | Updated ADRs + gap list |
| Week 3–4 | Draft any required follow-up ADRs from gap list | Additional accepted/proposed ADRs |
| Ongoing | Enforce ADR updates in PRs; quarterly drift checks | Current ADR corpus |

## Success metrics

- All major current architectural decisions are represented in `docs/adr/`.
- Security-sensitive invariants have explicit ADR coverage and maintainer sign-off.
- New architectural changes routinely include ADR additions/updates.
- Contributors can answer "why is it designed this way?" from ADRs plus canonical docs without code archaeology.
