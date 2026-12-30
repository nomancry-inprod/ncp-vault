<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/y2k-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/y2k-light.png">
    <img src="assets/brand/y2k-light.png" width="280" alt="ncp-vault logo">
  </picture>
</p>

# nomancry-inprod/ncp-vault

Zero-Trust Secrets & Key Management Daemon (KMS / Ephemeral Vault) in pure **NC (`.nc`)**. Default port `:7434`.

![Architecture](assets/architecture.svg)

## Key Capabilities

| Feature | Implementation |
|---|---|
| Compile-time Lease Safety | `linear struct SecretLease`: must be consumed by `veil_lease_revoke` |
| Pure Crypto Core (`uses []`) | `crypto_kdf` + `XChaCha20-Poly1305` AEAD + Keyed BLAKE2b-256 Encrypt-then-MAC (`ct_eq`) |
| Key Rotation & Transit | Versioned keys (`v1..vN`) with tenant-bound AAD (`VENC1:<ver>:<nonce>:<ct>:<mac>`) |
| Tamper-Evident Audit | Append-only BLAKE2b-256 Merkle-chained WAL (`wal.veil`) with `verify` |
| Crash Recovery | An unterminated last WAL line is dropped on the next writable open; damage anywhere else still fails |
| Single Writer | One process may write to a vault directory at a time |
| Capability Policy | `allow = ["IO", "FS.Read", "FS.Write", "Clock", "Crypto.Rng", "CLI", "Net.Listen"]`, `deny = ["Proc", "Net.Http", "Net.Https", "FFI"]` |

## Quickstart

```sh
nc check --manifest nc.toml
nc test src/main.nc
nc build --release src/main.nc
./veil serve --dir ./veil_data --port 7434 --auth-token "$VEIL_TOKEN"
```

## Operating notes

- While `serve` is running, change the vault through HTTP. `exec` commands that write fail with `vault is in use by another process`; `stats`, `verify`, `metrics`, `exec --q STATS` and `exec --q VERIFY` keep working.
- Stop the server with SIGTERM or Ctrl+C so it releases the lock. After a hard kill, the next `serve` waits up to 15 seconds for the old lock to expire.
- `verify` reports `"torn_tail": true` when the last write is incomplete.
- Secret names, tenants and key names must not contain `|` or line breaks.
- Requests are limited to 64 KiB. A body needs `Content-Length`; chunked encoding is rejected.
