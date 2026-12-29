<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/orbit-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/orbit-light.png">
    <img src="assets/brand/orbit-light.png" width="280" alt="ncp-vault logo">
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
| Capability Policy | `allow = ["IO", "FS.Read", "FS.Write", "Clock", "CLI", "Net.Listen"]`, `deny = ["Proc", "Net.Http", "Net.Https", "FFI"]` |

## Quickstart

```sh
nc check --manifest nc.toml
nc test src/main.nc
nc build --release src/main.nc
./veil serve --dir ./veil_data --port 7434 --auth-token "$VEIL_TOKEN"
```
