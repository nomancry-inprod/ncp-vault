# GLOSSARY.md — Domain Vocabulary for `ncp-vault`

Pure domain definitions for `ncp-vault` (`:7434`, `v0.2.0`).

| Term | Domain Definition | Invariants & Edge Cases | Not to Be Confused With |
| :--- | :--- | :--- | :--- |
| **SecretLease** | Linear resource handle granting bounded, audited access to a decrypted secret version. | Must be explicitly consumed or released once. | Long-lived cached plaintext strings. |
| **VeilQL** | Dedicated query language for accessing and managing vault secrets and policies. | Enforces explicit policy checks before returning sealed material. | Unrestricted raw SQL. |
| **Atomic Compaction** | Crash-safe rewrite reclaiming superseded secret versions via temp snapshot and atomic rename. | Leaves the prior valid store intact on crash or torn tail. | Destructive in-place truncation. |
| **Bearer Verification** | Case-insensitive RFC 9110 Authorization header extraction and constant-time validation. | Fails closed on malformed or missing credentials. | Optional/permissive middleware. |
