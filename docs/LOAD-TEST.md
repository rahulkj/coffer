# Coffer load test results

Reproducible measurements of the secret-read hot path, taken 2026-12-12
on a development laptop (arm64, 11 cores), Docker Postgres 17, loopback
only. Absolute numbers will differ on your hardware; the shape (where
the ceiling is, what does *not* help) is the durable part.

Harness: `ci/loadtest` (stdlib-only Go). Re-run it against your own
deployment before quoting these numbers for capacity planning.

## Scenario

The question was: *1M users, each downloading 10 secrets — how fast does
the system handle it?* Two clarifications drive the methodology:

1. **Registered users don't load the server; concurrent in-flight
   requests do.** 1M accounts with occasional bursts is a concurrency
   question, not a user-count question.
2. **Login is a separate path.** Argon2id verification measured
   50–90 ms per login on this machine and is rate-limited per client
   address by design. The read hot path (bearer token → secret) is what
   scales with downloads, so it is what this test measures. Seeded
   users/tokens were inserted directly in SQL (one shared password hash)
   to avoid spending the test budget on Argon2 — 20,000 users, each with
   a `/prod` read grant, a `prod` reader membership, and a session
   token. Each request: pick a random user/token, `GET` one of
   `/prod/s0`…`/prod/s9`.

## Results — Postgres 17, pool 10 (defaults), pre-fix

| Concurrency | Requests | Throughput | mean | p50 | p90 | p99 | Errors |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 10 | 2,000 | 2,450 rps | 4.1 ms | 3.6 ms | 4.9 ms | 15.6 ms | 0 |
| 50 | 10,000 | 3,433 rps | 14.5 ms | 13.6 ms | 22.3 ms | 31.7 ms | 0 |
| 100 | 20,000 | 3,924 rps | 25.4 ms | 23.6 ms | 40.7 ms | 59.7 ms | 0 |
| 250 | 50,000 | 4,084 rps | 61.1 ms | 56.1 ms | 100.8 ms | 150.0 ms | 0 |
| 500 | 100,000 | 4,191 rps | 119.1 ms | 109.4 ms | 197.8 ms | 296.0 ms | 0 |

Throughput plateaus at ~4.2k rps while latency grows linearly with
concurrency — a saturated shared resource, not a stall. Zero errors at
every level.

## What saturates (and what doesn't)

Postgres CPU sat at ~102% (one core) throughout the plateau.

- **Pool size is not the lever beyond ~10–25.** Pool 25 at 500
  concurrency: 4,439 rps. Pool 50: 3,894 rps (noise/contention — no
  gain). Connections were never the constraint; Postgres CPU was.
- **ML-KEM decapsulation is not the lever either:** 1024-bit
  decapsulate measured at ~60 µs/op standalone (~0.25 core at 4k rps).
- **`pg_stat_statements` breakdown** (30k reads, pool 25): auth query
  4,159 ms total (0.139 ms mean, 55%), audit `INSERT` 1,860 ms
  (0.062 ms), secret `SELECT` 720 ms (0.024 ms), token-touch `UPDATE`
  719 ms across 15.5k calls (first-touch-per-token effect; steady
  state throttles to 1/min/token).

### Fix applied: memberships folded into the auth query

Each read paid a separate `MembershipsForUser` round trip added by the
namespace gate. `AuthByTokenHash` now LEFT JOINs memberships (+ the
namespace `disabled` flag) into the single auth query, deduplicating
the grants×memberships cross product in the scan — one round trip
total, as before namespaces:

| Concurrency (pool 25) | Before | After (folded auth) |
| --- | --- | --- |
| 100 | 4,101 rps, p99 57.9 ms | 4,589 rps, p99 57.0 ms |
| 250 | 4,271 rps, p99 143.3 ms | 4,649 rps, p99 152.9 ms |

≈ +9–12% throughput at moderate concurrency. Also fixed: the
token-toucher's in-memory map now hard-bounds at 4,096 entries with
arbitrary eviction (same pattern the login limiter already used), so a
fleet touching many distinct tokens can't grow it without limit.

## SQLite baseline (for contrast)

Single-process SQLite (one connection, in-process), one read token,
proves the ceiling above is the *database tier*, not the server:

| Concurrency | Throughput | p50 | p99 | Errors |
| --- | --- | --- | --- | --- |
| 10 | 6,352 rps | 1.4 ms | 4.5 ms | 0 |
| 50 | 6,704 rps | 6.7 ms | 20.7 ms | 0 |

Local SQLite beats networked Docker Postgres on loopback here. That
does **not** make SQLite the production answer: one writer, no
replicas, no failover. It locates the cost correctly — per-request
database round trips, not Coffer's crypto or HTTP layers.

## Extrapolating to 1M users × 10 secrets

- **10M reads total.** At the measured ~4.4k rps ceiling (single
  replica, single Postgres, laptop-class), a simultaneous
  everyone-at-once burst drains in ~35–40 minutes. Spread over a day
  it's ~116 rps average — trivial.
- **10 concurrent downloaders** (the literal small case): p50 ≈ 3.6 ms,
  p99 ≈ 16 ms.
- **Scaling out replicas helps until Postgres saturates** (it already
  saturates first here): the lever that matters is a bigger/faster
  Postgres (more cores), then PgBouncer to multiplex many replicas'
  pools into fewer server connections, then read replicas if your
  audit/write profile ever allows splitting reads (today every read
  writes one audit row to the primary).
- **Pool sizing:** 10–25 per replica is the useful range on a single
  Postgres; 50 bought nothing. Keep `replicas × pool` comfortably
  under `max_connections` and spend remaining headroom on the database
  itself.

## Reproduce

```sh
# Postgres (docker or your own), then a cofferd with the pool under test:
COFFER_DB_DRIVER=postgres DATABASE_URL=... COFFER_MASTER_KEY=... \
COFFER_DB_MAX_OPEN_CONNS=25 COFFER_DB_MAX_IDLE_CONNS=12 cofferd &

# Seed: admin login → namespace prod → 10 secrets (prod/s0..s9 →
# 20k users/tokens/grants/memberships via SQL (see git history of this
# file's test runs, or adapt: users share one password_hash; tokens are
# sha256 rows; tokens.txt holds the raw bearer tokens, one per line).

BASE=http://127.0.0.1:8080 TOKENS=tokens.txt CONC=250 TOTAL=50000 \
  go run ./ci/loadtest
```

Environment caveats: macOS arm64 laptop, Docker Desktop Postgres 17
(single container, loopback publish), Go server on the same host.
Treat absolutes as indicative; re-measure on target hardware.
