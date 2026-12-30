mod types

// Compile-time linear secret lease: every leased secret MUST be consumed
// by `veil_lease_revoke`. Forgetting to revoke or double-revoking is
// rejected statically by `nc check`.
// Compile-time Validated Type (Nomancry v4.1+) for TCP listen ports (0 = ephemeral, 1..=65535 = explicit).
pub type ListenPort = i64 where self >= 0 && self <= 65535

pub fn parse_listen_port(raw: str) -> res[ListenPort, str] {
    return ListenPort.parse(untrusted(raw))
}

pub linear struct SecretLease {
    token: str,
}

pub struct VaultStats {
    seq: i64,
    secret_count: i64,
    key_version: i64,
    active_leases: i64,
    revoked_leases: i64,
    transit_ops: i64,
    merkle_root: str,
}

pub struct VerifyResult {
    ok: bool,
    checked_frames: i64,
    merkle_root: str,
    torn_tail: bool,
    err: str,
}

pub struct LeaseOutcome {
    vault: VeilVault,
    lease_id: str,
    secret_name: str,
    secret_value: str,
    key_version: i64,
    expires_at_ms: i64,
    err: str,
}

pub struct TransitOutcome {
    vault: VeilVault,
    data: str,
    key_version: i64,
    err: str,
}

pub struct CmdResult {
    vault: VeilVault,
    ok: bool,
    status: i64,
    body_json: str,
}

pub struct VeilVault {
    dir: str,
    wal_path: str,
    seq: i64,
    last_hash: str,
    key_version: i64,
    secrets: map[str, str],
    secret_versions: map[str, i64],
    secret_names_nl: str,
    leases: map[str, str],
    lease_status: map[str, i64],
    lease_ids: vec[str],
    active_leases: i64,
    revoked_leases: i64,
    transit_ops: i64,
    secret_count: i64,
    wal_valid_len: i64,
    torn_tail: bool,
    lock_path: str,
}

pub struct WalFrame {
    seq: i64,
    op: str,
    name: str,
    ver: i64,
    payload: str,
    hash: str,
}
