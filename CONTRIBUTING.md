# Contributing

Contributions follow the Apache License, Version 2.0 (`LICENSE`).

## Local verification

```sh
nc check --manifest nc.toml
nc test src/main.nc
nc build --release src/main.nc
```

## Code rules

- Do not widen `nc.toml` `[policy]` permissions or remove entries from `deny`.
- Keep `src/merkle.nc` and `src/crypto_vault.nc` pure (`uses []`).
- Keep `linear struct SecretLease` linearity intact and use `ct_eq` for all hash, MAC, and token comparisons.
- Do not commit runtime data, WAL files, or keys.
