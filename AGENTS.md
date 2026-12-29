# Agents guide

`nomancry-inprod/ncp-vault` (`0.2.0`) is a secrets and key management daemon written in pure NC (`.nc`). It stores encrypted secrets in `wal.veil` and exposes a CLI and HTTP/1.1 server on `127.0.0.1:7434`.

## Repository layout

- `nc.toml`: package manifest (`entry = "src/main.nc"`) and capability policy.
- `src/types.nc`: data structs including `linear struct SecretLease` and `VeilVault`.
- `src/merkle.nc` and `src/crypto_vault.nc`: pure BLAKE2b-256, KDF, AEAD seal/open, and keyed MAC (`uses []`).
- `src/engine.nc`: WAL replay, secret storage, key version rotation, leases, transit ops, metrics, and replication.
- `src/vql.nc`: VeilQL command parser and dispatcher.
- `src/client.nc`: embedded `VeilClient` wrapper and service token rotation helper.
- `src/server.nc`: HTTP/1.1 request parser, bearer auth check, route dispatch, and TCP listener loop.
- `src/main.nc`: CLI entry point and 5 unit tests.

## Commands

```sh
nc check --manifest nc.toml
nc test src/main.nc
nc build --release src/main.nc
./veil serve --dir ./veil_data --port 7434 --auth-token "$VEIL_TOKEN" --master-pass "$VEIL_PASS"
```

## Rules

- Keep `src/merkle.nc` and `src/crypto_vault.nc` pure (`uses []`).
- Preserve `linear struct SecretLease` consumption via `veil_lease_revoke`.
- Compare hashes, MACs, and bearer tokens with `ct_eq`.
- Do not commit `.wal`, `.key`, `.tmp`, or `/data/` artifacts.
