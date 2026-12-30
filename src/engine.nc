mod engine

import types
import merkle
import crypto_vault

pub fn veil_empty(dir: str) -> VeilVault {
    let s: map[str, str] = map[str, str]()
    let sv: map[str, i64] = map[str, i64]()
    let ls: map[str, str] = map[str, str]()
    let lst: map[str, i64] = map[str, i64]()
    let lids: vec[str] = vec[str]()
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
        lease_ids: lids,
        active_leases: 0,
        revoked_leases: 0,
        transit_ops: 0,
        secret_count: 0,
        wal_valid_len: 0,
        torn_tail: false,
        lock_path: "",
    }
}

// Checks a line against the chain without touching vault state, so callers can
// reject it before anything reaches the disk.
pub fn veil_decode_frame(line: str, last_seq: i64, last_hash: str) -> res[WalFrame, str] {
    let trimmed: str = str_trim(line)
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

    if seq != last_seq + 1 { return Err("WAL sequence discontinuity") }
    if !ct_eq(prev, last_hash) { return Err("WAL prev_hash chain break") }
    let expected: str = veil_frame_hash(seq, ts_ms, op, name, ver, payload, prev)
    if !ct_eq(h, expected) { return Err("WAL BLAKE2b Merkle tamper detected") }
    return Ok(WalFrame { seq: seq, op: op, name: name, ver: ver, payload: payload, hash: h })
}

pub fn veil_apply_frame(v_in: VeilVault, f: WalFrame) -> VeilVault {
    let mut v: VeilVault = v_in
    v.seq = f.seq
    v.last_hash = f.hash
    if str_eq(f.op, "PUT") {
        if v.secrets.get(f.name).is_none() {
            v.secret_count = v.secret_count + 1
            if str_len(v.secret_names_nl) == 0 { v.secret_names_nl = f.name }
            else { v.secret_names_nl = str_concat(v.secret_names_nl, str_concat("\n", f.name)) }
        }
        v.secrets.set(f.name, f.payload)
        v.secret_versions.set(f.name, f.ver)
    }
    if str_eq(f.op, "ROTATE") {
        if f.ver > v.key_version { v.key_version = f.ver }
    }
    if str_eq(f.op, "LEASE") {
        if v.leases.get(f.payload).is_none() { v.lease_ids.push(f.payload) }
        v.leases.set(f.payload, f.name)
        v.lease_status.set(f.payload, 1)
        v.active_leases = v.active_leases + 1
    }
    if str_eq(f.op, "REVOKE") {
        if v.lease_status.get(f.payload).unwrap_or(0) == 1 {
            v.lease_status.set(f.payload, 2)
            v.active_leases = v.active_leases - 1
            v.revoked_leases = v.revoked_leases + 1
        }
    }
    if str_eq(f.op, "TRANSIT") {
        v.transit_ops = v.transit_ops + 1
    }
    return v
}

pub fn veil_apply_wal_line(v_in: VeilVault, line: str) -> res[VeilVault, str] {
    if str_len(str_trim(line)) == 0 { return Ok(v_in) }
    let f: WalFrame = veil_decode_frame(line, v_in.seq, v_in.last_hash)?
    return Ok(veil_apply_frame(v_in, f))
}

// Every acknowledged write ends in a newline, so only an unterminated last line can
// be a torn write. A bad frame anywhere else is corruption and still fails the open.
pub fn veil_open(dir: str) -> res[VeilVault, str]
    uses [FS.Read, FS.Write]
{
    if !fs_exists(dir) {
        let _mk: i64 = fs_mkdir(dir)?
    }
    let mut v: VeilVault = veil_empty(dir)
    if !fs_exists(v.wal_path) { return Ok(v) }
    let buf: str = fs_read(v.wal_path)?
    let mut pos: i64 = 0
    let total: i64 = str_len(buf)
    while pos < total {
        let nl: i64 = find_char(buf, "\n", pos)
        if nl < 0 {
            v.torn_tail = true
            match veil_apply_wal_line(v, str_slice(buf, pos, total)) {
                Ok(nv) => {
                    v = nv
                    v.wal_valid_len = total
                }
                Err(_) => {}
            }
            return Ok(v)
        }
        v = veil_apply_wal_line(v, str_slice(buf, pos, nl))?
        pos = nl + 1
        v.wal_valid_len = pos
    }
    return Ok(v)
}

// Cuts the WAL back to its valid prefix. Only the writer-lock holder may call this:
// the "torn" bytes could be another process's append in progress.
pub fn veil_repair(v_in: VeilVault) -> res[VeilVault, str]
    uses [FS.Read, FS.Write]
{
    let mut v: VeilVault = v_in
    if fs_exists(v.wal_path) {
        let raw: str = fs_read(v.wal_path)?
        if str_len(raw) < v.wal_valid_len { return Err("WAL is shorter than its committed length") }
        let mut prefix: str = str_slice(raw, 0, v.wal_valid_len)
        if str_len(prefix) > 0 && !str_ends_with(prefix, "\n") { prefix = str_concat(prefix, "\n") }
        let _n: i64 = fs_write_atomic(v.wal_path, prefix)?
        v.wal_valid_len = str_len(prefix)
    }
    v.torn_tail = false
    return Ok(v)
}

// `lines` must already be validated against `v`. Returns the new WAL length.
fn veil_write_lines(v: VeilVault, lines: str) -> res[i64, str]
    uses [FS.Read, FS.Write]
{
    if v.torn_tail { return Err("WAL has a torn tail: repair it before writing") }
    if str_len(v.lock_path) > 0 && !fs_exists(v.lock_path) { return Err("vault writer lock lost") }
    match fs_append(v.wal_path, lines) {
        Ok(_) => return Ok(v.wal_valid_len + str_len(lines)),
        Err(e) => {
            // The append may have written part of the data; the next one must not land after it.
            match veil_repair(v) {
                Ok(_) => {}
                Err(_) => {
                    // Give up the lock so no further write is accepted. The next open repairs the tail.
                    if str_len(v.lock_path) > 0 { let _rm: res[i64, str] = fs_remove(v.lock_path) }
                }
            }
            return Err(e)
        }
    }
}

pub fn veil_wal_field_ok(s: str) -> bool {
    return !str_contains(s, "|") && !str_contains(s, "\n") && !str_contains(s, "\r")
}

pub fn veil_append(v_in: VeilVault, op: str, name: str, ver: i64, payload: str) -> res[VeilVault, str]
    uses [FS.Read, FS.Write, Clock]
{
    if !veil_wal_field_ok(name) { return Err("invalid name: '|' and line breaks are not allowed") }
    let line: str = veil_encode_wal_line(v_in.seq + 1, clock_now_ms(), op, name, ver, payload, v_in.last_hash)
    let f: WalFrame = veil_decode_frame(line, v_in.seq, v_in.last_hash)?
    let new_len: i64 = veil_write_lines(v_in, line)?
    let mut v: VeilVault = veil_apply_frame(v_in, f)
    v.wal_valid_len = new_len
    return Ok(v)
}

pub fn veil_put_secret(v_in: VeilVault, tenant: str, name: str, plaintext: str, key: secret[bytes[32]]) -> res[VeilVault, str]
    uses [FS.Read, FS.Write, Clock]
{
    let scoped: str = str_concat(tenant, str_concat("::", name))
    let sealed: str = veil_aead_seal(key, v_in.seq + 1, tenant, name, v_in.key_version, plaintext)
    return veil_append(v_in, "PUT", scoped, v_in.key_version, sealed)
}

pub fn veil_rotate_key(v_in: VeilVault, name: str) -> res[VeilVault, str]
    uses [FS.Read, FS.Write, Clock]
{
    let next_ver: i64 = v_in.key_version + 1
    return veil_append(v_in, "ROTATE", name, next_ver, str_concat("v", i64_to_str(next_ver)))
}

pub fn veil_lease_open(v_in: VeilVault, tenant: str, name: str, ttl_ms: i64, key: secret[bytes[32]]) -> LeaseOutcome
    uses [FS.Read, FS.Write, Clock]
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
    uses [FS.Read, FS.Write, Clock]
{
    let lid: str = lease.token
    if v_in.lease_status.get(lid).unwrap_or(0) != 1 {
        return Err("lease not active or already revoked")
    }
    let scoped: str = v_in.leases.get(lid).unwrap_or("unknown")
    return veil_append(v_in, "REVOKE", scoped, v_in.key_version, lid)
}

pub fn veil_lease_revoke_by_id(v_in: VeilVault, lease_id: str) -> res[VeilVault, str]
    uses [FS.Read, FS.Write, Clock]
{
    let lease: SecretLease = veil_lease_begin(lease_id)
    return veil_lease_revoke(v_in, lease)
}

pub fn veil_transit_enc(v_in: VeilVault, tenant: str, key_name: str, plaintext: str, key: secret[bytes[32]]) -> TransitOutcome
    uses [FS.Read, FS.Write, Clock]
{
    let ct: str = veil_aead_seal(key, v_in.seq + 1, tenant, key_name, v_in.key_version, plaintext)
    let wr: res[VeilVault, str] = veil_append(v_in, "TRANSIT", key_name, v_in.key_version, "enc")
    match wr {
        Err(e) => return TransitOutcome { vault: v_in, data: "", key_version: v_in.key_version, err: e },
        Ok(nv) => return TransitOutcome { vault: nv, data: ct, key_version: nv.key_version, err: "" },
    }
}

pub fn veil_transit_dec(v_in: VeilVault, tenant: str, key_name: str, ciphertext: str, key: secret[bytes[32]]) -> TransitOutcome
    uses [FS.Read, FS.Write, Clock]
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
        Err(e) => return VerifyResult { ok: false, checked_frames: 0, merkle_root: "", torn_tail: false, err: e },
        Ok(rv) => return VerifyResult { ok: true, checked_frames: rv.seq, merkle_root: rv.last_hash, torn_tail: rv.torn_tail, err: "" },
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

// All or nothing: the whole chunk is validated in memory, then written in one append.
pub fn veil_apply_replication_chunk(v_in: VeilVault, chunk: str) -> res[VeilVault, str]
    uses [FS.Read, FS.Write]
{
    let mut v: VeilVault = v_in
    let mut lines: str = ""
    for raw in str_split(chunk, "\n") {
        let line: str = str_trim(raw)
        if str_len(line) > 0 {
            v = veil_apply_wal_line(v, line)?
            lines = str_concat(lines, str_concat(line, "\n"))
        }
    }
    if str_len(lines) == 0 { return Ok(v_in) }
    v.wal_valid_len = veil_write_lines(v_in, lines)?
    return Ok(v)
}

// Atomically rewrites wal.veil with only live secrets, current key_version,
// and active leases on a fresh Merkle chain.
pub fn veil_compact(v_in: VeilVault) -> res[VeilVault, str]
    uses [FS.Read, FS.Write, Clock]
{
    if v_in.torn_tail { return Err("WAL has a torn tail: repair it before compacting") }
    if str_len(v_in.lock_path) > 0 && !fs_exists(v_in.lock_path) { return Err("vault writer lock lost") }
    let now: i64 = clock_now_ms()
    let mut nv: VeilVault = veil_empty(v_in.dir)
    nv.lock_path = v_in.lock_path
    let mut out_wal: str = ""
    if v_in.key_version > 1 {
        let rline: str = veil_encode_wal_line(nv.seq + 1, now, "ROTATE", "primary", v_in.key_version, str_concat("v", i64_to_str(v_in.key_version)), nv.last_hash)
        nv = veil_apply_wal_line(nv, rline)?
        out_wal = str_concat(out_wal, rline)
    }
    if str_len(v_in.secret_names_nl) > 0 {
        let names: vec[str] = str_split(v_in.secret_names_nl, "\n")
        let mut i: i64 = 0
        while i < names.len() {
            let name: str = names[i]
            let payload: str = v_in.secrets.get(name).unwrap_or("")
            if str_len(name) > 0 && str_len(payload) > 0 {
                let ver: i64 = v_in.secret_versions.get(name).unwrap_or(1)
                let pline: str = veil_encode_wal_line(nv.seq + 1, now, "PUT", name, ver, payload, nv.last_hash)
                nv = veil_apply_wal_line(nv, pline)?
                out_wal = str_concat(out_wal, pline)
            }
            i = i + 1
        }
    }
    let mut j: i64 = 0
    while j < v_in.lease_ids.len() {
        let lid: str = v_in.lease_ids[j]
        if v_in.lease_status.get(lid).unwrap_or(0) == 1 {
            let sname: str = v_in.leases.get(lid).unwrap_or("")
            if str_len(sname) > 0 {
                let sver: i64 = v_in.secret_versions.get(sname).unwrap_or(1)
                let lline: str = veil_encode_wal_line(nv.seq + 1, now, "LEASE", sname, sver, lid, nv.last_hash)
                nv = veil_apply_wal_line(nv, lline)?
                out_wal = str_concat(out_wal, lline)
            }
        }
        j = j + 1
    }
    let _n: i64 = fs_write_atomic(v_in.wal_path, out_wal)?
    nv.wal_valid_len = str_len(out_wal)
    nv.torn_tail = false
    return Ok(nv)
}
