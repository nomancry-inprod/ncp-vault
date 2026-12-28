# Security policy

## Supported versions

| Version | Status |
| --- | --- |
| `0.2.0` | Current (`nc.toml`) |

## Reporting a vulnerability

Report vulnerabilities privately to the `nomancry-inprod` maintainers via GitHub Security Advisories. Do not open public issues with active exploits or secret material.

## Deployment requirements and known limits

- Capability policy (`nc.toml`): allows `IO`, `FS.Read`, `FS.Write`, `Clock`, `CLI`, `Net.Listen`; denies `Proc`, `Net.Http`, `Net.Https`, `FFI`.
- Always pass a strong `--master-pass`. Omitting it falls back to `"veil-dev-passphrase"`.
- Always pass a non-empty `--auth-token`. Omitting it disables bearer auth on all routes.
- Clients must send exact casing `Authorization: Bearer <token>`.
- `veil_serve` binds to `127.0.0.1` over plaintext HTTP/1.1 with no built-in TLS.
- `veil_rotate_key` increments `key_version` without rotating `master_key`, and lease TTL expiration is not enforced on revoke or replay.
