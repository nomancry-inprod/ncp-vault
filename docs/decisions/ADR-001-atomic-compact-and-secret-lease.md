# ADR-001: Linear SecretLease Handling and Atomic Compaction with RFC 9110 Auth

- **Status:** Accepted
- **Date:** 2026-12-30
- **Scope:** `ncp-vault` (`:7434`, `v0.2.0`)

## Context

Secret stores must guarantee both cryptographic integrity and bounded lifetime of secret material while reclaiming superseded secret versions safely without corrupting state on crash.

## Decision

Enforce explicit capability checks, `pre`/`post` contracts on auth/sealing/content-length parsing, case-insensitive RFC 9110 header extraction, `defer` socket cleanup, Merkle auditing (`src/merkle.nc`), VeilQL (`src/vql.nc`), and crash-safe atomic compaction (`POST /v1/compact` and `POST /compact`).

## Alternatives Considered

| Option | Pros | Cons | Reason Rejected |
| :--- | :--- | :--- | :--- |
| In-place overwrite of secret log records | Minimal disk usage | Crash mid-write risks torn/corrupted secret store | Violates durability and auditability. |
| External database backend for secrets | Delegates compaction to DB | Adds external operational dependency and attack surface | Self-contained daemon keeps threat model tight. |

## Consequences

- **Positive:** Deterministic secret lifecycle, crash-safe compaction verified with torn-tail tests, and `provide { FakeClock }` testability.
- **Negative / Trade-offs:** Compaction temporarily requires extra disk headroom while building the compacted snapshot before atomic swap.
- **Follow-up / Verification:** Verified on `nc v0.0.44` via `nc check`, `nc test`, and `nc build --release`.
