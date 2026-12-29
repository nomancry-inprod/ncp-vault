mod engine

import types
import merkle
import crypto_vault

pub fn veil_empty(dir: str) -> VeilVault {
    let s: map[str, str] = map[str, str]()
    let sv: map[str, i64] = map[str, i64]()
    let ls: map[str, str] = map[str, str]()
    let lst: map[str, i64] = map[str, i64]()
    return VeilVault {
        dir: dir,
        wal_path: str_concat(dir, "/wal.veil"),
        seq: 0,
        last_hash: veil_zero_hash(),
        key_version: 1,
        secrets: s,
        secret_versions: sv,
        secret_names_nl: "",
        leases: ls,
        lease_status: lst,
        active_leases: 0,
        revoked_leases: 0,
        transit_ops: 0,
        secret_count: 0,
    }
}

pub fn veil_apply_wal_line(v_in: VeilVault, line: str) -> res[VeilVault, str] {
    let trimmed: str = str_trim(line)
    if str_len(trimmed) == 0 { return Ok(v_in) }
    let p1: i64 = find_char(trimmed, "|", 0)
    let p2: i64 = find_char(trimmed, "|", p1 + 1)
    let p3: i64 = find_char(trimmed, "|", p2 + 1)
    let p4: i64 = find_char(trimmed, "|", p3 + 1)
    let p5: i64 = find_char(trimmed, "|", p4 + 1)
    let p6: i64 = find_char(trimmed, "|", p5 + 1)
    let p7: i64 = find_char(trimmed, "|", p6 + 1)
    if p1 < 0 || p2 < 0 || p3 < 0 || p4 < 0 || p5 < 0 || p6 < 0 || p7 < 0 {
        return Err("corrupt WAL frame")
    }
    let seq: i64 = parse_i64(str_slice(trimmed, 0, p1))
    let ts_ms: i64 = parse_i64(str_slice(trimmed, p1 + 1, p2))
    let op: str = str_slice(trimmed, p2 + 1, p3)
    let name: str = str_slice(trimmed, p3 + 1, p4)
    let ver: i64 = parse_i64(str_slice(trimmed, p4 + 1, p5))
    let prev: str = str_slice(trimmed, p5 + 1, p6)
    let h: str = str_slice(trimmed, p6 + 1, p7)
    let payload: str = str_slice(trimmed, p7 + 1, str_len(trimmed))

    if seq != v_in.seq + 1 { return Err("WAL sequence discontinuity") }
    if !ct_eq(prev, v_in.last_hash) { return Err("WAL prev_hash chain break") }
    let expected: str = veil_frame_hash(seq, ts_ms, op, name, ver, payload, prev)
    if !ct_eq(h, expected) { return Err("WAL BLAKE2b Merkle tamper detected") }

    let mut v: VeilVault = v_in
    v.seq = seq
    v.last_hash = h
    if str_eq(op, "PUT") {
        if v.secrets.get(name).is_none() {
            v.secret_count = v.secret_count + 1
            if str_len(v.secret_names_nl) == 0 { v.secret_names_nl = name }
            else { v.secret_names_nl = str_concat(v.secret_names_nl, str_concat("\n", name)) }
        }
        v.secrets.set(name, payload)
        v.secret_versions.set(name, ver)
    }
    if str_eq(op, "ROTATE") {
        if ver > v.key_version { v.key_version = ver }
    }
    if str_eq(op, "LEASE") {
        v.leases.set(payload, name)
        v.lease_status.set(payload, 1)
        v.active_leases = v.active_leases + 1
    }
    if str_eq(op, "REVOKE") {
        if v.lease_status.get(payload).unwrap_or(0) == 1 {
            v.lease_status.set(payload, 2)
            v.active_leases = v.active_leases - 1
            v.revoked_leases = v.revoked_leases + 1
        }
    }
    if str_eq(op, "TRANSIT") {
        v.transit_ops = v.transit_ops + 1
    }
    return Ok(v)
}

pub fn veil_open(dir: str) -> res[VeilVault, str]
    uses [FS.Read, FS.Write]
{
    if !fs_exists(dir) {
        let mk: res[i64, str] = fs_mkdir(dir)
        match mk {
            Ok(_) => {}
            Err(e) => return Err(e),
        }
    }
    let mut v: VeilVault = veil_empty(dir)
    if fs_exists(v.wal_path) {
        let raw_r: res[str, str] = fs_read(v.wal_path)
        match raw_r {
            Err(e) => return Err(e),
            Ok(buf) => {
                let mut pos: i64 = 0
                let total: i64 = str_len(buf)
                while pos < total {
                    let nl: i64 = find_char(buf, "\n", pos)
                    let mut end: i64 = total
                    if nl >= 0 { end = nl }
                    let line: str = str_slice(buf, pos, end)
                    let ar: res[VeilVault, str] = veil_apply_wal_line(v, line)
                    match ar {
                        Ok(nv) => { v = nv }
                        Err(e) => return Err(e),
                    }
                    if nl < 0 { pos = total } else { pos = nl + 1 }
                }
            }
        }
    }
    return Ok(v)
}

pub fn veil_append(v_in: VeilVault, op: str, name: str, ver: i64, payload: str) -> res[VeilVault, str]
    uses [FS.Write, Clock]
{
    let ts_ms: i64 = clock_now_ms()
    let next_seq: i64 = v_in.seq + 1
    let line: str = veil_encode_wal_line(next_seq, ts_ms, op, name, ver, payload, v_in.last_hash)
    let ap: res[i64, str] = fs_append(v_in.wal_path, line)
    match ap {
        Err(e) => return Err(e),
        Ok(_) => return veil_apply_wal_line(v_in, line),
    }
}

pub fn veil_put_secret(v_in: VeilVault, tenant: str, name: str, plaintext: str, key: secret[bytes[32]]) -> res[VeilVault, str]
    uses [FS.Write, Clock]
{
    let scoped: str = str_concat(tenant, str_concat("::", name))
    let sealed: str = veil_aead_seal(key, v_in.seq + 1, tenant, name, v_in.key_version, plaintext)
    return veil_append(v_in, "PUT", scoped, v_in.key_version, sealed)
}

pub fn veil_rotate_key(v_in: VeilVault, name: str) -> res[VeilVault, str]
    uses [FS.Write, Clock]
{
    let next_ver: i64 = v_in.key_version + 1
    return veil_append(v_in, "ROTATE", name, next_ver, str_concat("v", i64_to_str(next_ver)))
}

pub fn veil_lease_open(v_in: VeilVault, tenant: str, name: str, ttl_ms: i64, key: secret[bytes[32]]) -> LeaseOutcome
    uses [FS.Write, Clock]
{
    if ttl_ms <= 0 {
        return LeaseOutcome { vault: v_in, lease_id: "", secret_name: name, secret_value: "", key_version: 0, expires_at_ms: 0, err: "invalid ttl_ms" }
    }
    let scoped: str = str_concat(tenant, str_concat("::", name))
    let stored: str = v_in.secrets.get(scoped).unwrap_or("")
    if str_len(stored) == 0 {
        return LeaseOutcome { vault: v_in, lease_id: "", secret_name: name, secret_value: "", key_version: 0, expires_at_ms: 0, err: "secret not found" }
    }
    let dec: res[str, str] = veil_aead_open(key, tenant, name, stored)
    match dec {
        Err(e) => return LeaseOutcome { vault: v_in, lease_id: "", secret_name: name, secret_value: "", key_version: 0, expires_at_ms: 0, err: e },
        Ok(pt) => {
            let now: i64 = clock_now_ms()
            let lid: str = str_concat("vls_", str_slice(veil_blake2b_hex(str_concat(scoped, i64_to_str(now + v_in.seq))), 0, 24))
            let ver: i64 = v_in.secret_versions.get(scoped).unwrap_or(1)
            let wr: res[VeilVault, str] = veil_append(v_in, "LEASE", scoped, ver, lid)
            match wr {
                Err(e) => return LeaseOutcome { vault: v_in, lease_id: "", secret_name: name, secret_value: "", key_version: 0, expires_at_ms: 0, err: e },
                Ok(nv) => return LeaseOutcome {
                    vault: nv,
                    lease_id: lid,
                    secret_name: name,
                    secret_value: pt,
                    key_version: ver,
                    expires_at_ms: now + ttl_ms,
                    err: "",
                },
            }
        }
    }
}

pub fn veil_lease_begin(lease_id: str) -> SecretLease {
    return SecretLease { token: lease_id }
}

// Consumes linear SecretLease — compile-time proof that secret handle was revoked.
pub fn veil_lease_revoke(v_in: VeilVault, lease: SecretLease) -> res[VeilVault, str]
    uses [FS.Write, Clock]
{
    let lid: str = lease.token
    if v_in.lease_status.get(lid).unwrap_or(0) != 1 {
        return Err("lease not active or already revoked")
    }
    let scoped: str = v_in.leases.get(lid).unwrap_or("unknown")
    return veil_append(v_in, "REVOKE", scoped, v_in.key_version, lid)
}

pub fn veil_lease_revoke_by_id(v_in: VeilVault, lease_id: str) -> res[VeilVault, str]
    uses [FS.Write, Clock]
{
    let lease: SecretLease = veil_lease_begin(lease_id)
    return veil_lease_revoke(v_in, lease)
}

pub fn veil_transit_enc(v_in: VeilVault, tenant: str, key_name: str, plaintext: str, key: secret[bytes[32]]) -> TransitOutcome
    uses [FS.Write, Clock]
{
    let ct: str = veil_aead_seal(key, v_in.seq + 1, tenant, key_name, v_in.key_version, plaintext)
    let wr: res[VeilVault, str] = veil_append(v_in, "TRANSIT", key_name, v_in.key_version, "enc")
    match wr {
        Err(e) => return TransitOutcome { vault: v_in, data: "", key_version: v_in.key_version, err: e },
        Ok(nv) => return TransitOutcome { vault: nv, data: ct, key_version: nv.key_version, err: "" },
    }
}

pub fn veil_transit_dec(v_in: VeilVault, tenant: str, key_name: str, ciphertext: str, key: secret[bytes[32]]) -> TransitOutcome
    uses [FS.Write, Clock]
{
    let pt_r: res[str, str] = veil_aead_open(key, tenant, key_name, ciphertext)
    match pt_r {
        Err(e) => return TransitOutcome { vault: v_in, data: "", key_version: v_in.key_version, err: e },
        Ok(pt) => {
            let wr: res[VeilVault, str] = veil_append(v_in, "TRANSIT", key_name, v_in.key_version, "dec")
            match wr {
                Err(e) => return TransitOutcome { vault: v_in, data: "", key_version: v_in.key_version, err: e },
                Ok(nv) => return TransitOutcome { vault: nv, data: pt, key_version: nv.key_version, err: "" },
            }
        }
    }
}

pub fn veil_stats(v: VeilVault) -> VaultStats {
    return VaultStats {
        seq: v.seq,
        secret_count: v.secret_count,
        key_version: v.key_version,
        active_leases: v.active_leases,
        revoked_leases: v.revoked_leases,
        transit_ops: v.transit_ops,
        merkle_root: v.last_hash,
    }
}

pub fn veil_verify_on_disk(v: VeilVault) -> VerifyResult
    uses [FS.Read, FS.Write]
{
    let re: res[VeilVault, str] = veil_open(v.dir)
    match re {
        Err(e) => return VerifyResult { ok: false, checked_frames: 0, merkle_root: "", err: e },
        Ok(rv) => return VerifyResult { ok: true, checked_frames: rv.seq, merkle_root: rv.last_hash, err: "" },
    }
}

pub fn veil_metrics_prom(v: VeilVault) -> str {
    let mut out: str = "# TYPE veil_wal_seq counter\nveil_wal_seq "
    out = str_concat(out, i64_to_str(v.seq))
    out = str_concat(out, "\n# TYPE veil_secrets_total gauge\nveil_secrets_total ")
    out = str_concat(out, i64_to_str(v.secret_count))
    out = str_concat(out, "\n# TYPE veil_key_version gauge\nveil_key_version ")
    out = str_concat(out, i64_to_str(v.key_version))
    out = str_concat(out, "\n# TYPE veil_active_leases gauge\nveil_active_leases ")
    out = str_concat(out, i64_to_str(v.active_leases))
    out = str_concat(out, "\n# TYPE veil_revoked_leases counter\nveil_revoked_leases ")
    out = str_concat(out, i64_to_str(v.revoked_leases))
    out = str_concat(out, "\n# TYPE veil_transit_ops_total counter\nveil_transit_ops_total ")
    out = str_concat(out, i64_to_str(v.transit_ops))
    return str_concat(out, "\n")
}

pub fn veil_replicate_from(v: VeilVault, since_seq: i64) -> res[str, str]
    uses [FS.Read]
{
    if !fs_exists(v.wal_path) { return Ok("") }
    let raw_r: res[str, str] = fs_read(v.wal_path)
    match raw_r {
        Err(e) => return Err(e),
        Ok(buf) => {
            let mut out: str = ""
            let mut pos: i64 = 0
            let total: i64 = str_len(buf)
            while pos < total {
                let nl: i64 = find_char(buf, "\n", pos)
                let mut end: i64 = total
                if nl >= 0 { end = nl }
                let line: str = str_trim(str_slice(buf, pos, end))
                if str_len(line) > 0 {
                    let p1: i64 = find_char(line, "|", 0)
                    if p1 > 0 && parse_i64(str_slice(line, 0, p1)) > since_seq {
                        out = str_concat(out, str_concat(line, "\n"))
                    }
                }
                if nl < 0 { pos = total } else { pos = nl + 1 }
            }
            return Ok(out)
        }
    }
}

pub fn veil_apply_replication_chunk(v_in: VeilVault, chunk: str) -> res[VeilVault, str]
    uses [FS.Write]
{
    let mut v: VeilVault = v_in
    let mut pos: i64 = 0
    let total: i64 = str_len(chunk)
    while pos < total {
        let nl: i64 = find_char(chunk, "\n", pos)
        let mut end: i64 = total
        if nl >= 0 { end = nl }
        let line: str = str_trim(str_slice(chunk, pos, end))
        if str_len(line) > 0 {
            let ar: res[VeilVault, str] = veil_apply_wal_line(v, line)
            match ar {
                Err(e) => return Err(e),
                Ok(nv) => {
                    let ap: res[i64, str] = fs_append(v.wal_path, str_concat(line, "\n"))
                    match ap {
                        Err(e) => return Err(e),
                        Ok(_) => { v = nv }
                    }
                }
            }
        }
        if nl < 0 { pos = total } else { pos = nl + 1 }
    }
    return Ok(v)
}
